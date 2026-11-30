"""Ruijie eWeb RPC adapter for LabProbe Hub.

Only exposes a strict product-level whitelist. The Android client never sees
router credentials, sid/auth tokens, or arbitrary RPC method names.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlparse

import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from flask import Blueprint, jsonify, request
from router_capabilities import firmware_features
from router_core.ddns_status import merge_ddns_status
from router_core.terminal_presence import normalize_terminal_presence, strict_terminal_schema, terminal_presence_counts

HUB_ROUTER_API_VERSION = "1.0"
DEFAULT_ROUTER_URL = "http://192.168.5.1"
LOGIN_AES_PASSWORD = "RjYkhwzx$2018!"
REQUEST_SIGN_SECRET = "Web@Rj$2020!"
AUTH_RETRY_BACKOFF_SECONDS = 60


class RouterRpcError(RuntimeError):
    def __init__(self, message: str, code: str = "ROUTER_RPC_FAILED", http_status: int = 502):
        super().__init__(message)
        self.code = code
        self.http_status = http_status


class RouterAuthExpired(RouterRpcError):
    def __init__(self, message: str = "路由器登录会话已失效"):
        super().__init__(message, "AUTH_EXPIRED", 401)


class RouterNotConfigured(RouterRpcError):
    def __init__(self):
        super().__init__("尚未配置路由器管理地址和密码", "ROUTER_NOT_CONFIGURED", 409)


def _clean_url(value: Any) -> str:
    raw = str(value or "").strip().rstrip("/")
    if not raw:
        return ""
    if not re.match(r"^https?://", raw, re.I):
        raw = "http://" + raw
    parsed = urlparse(raw)
    if not parsed.hostname:
        raise ValueError("路由器地址无效")
    return raw


def _safe_int(value: Any, default: int, minimum: int, maximum: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        parsed = default
    return max(minimum, min(maximum, parsed))


def _rate_bps(value: Any) -> int:
    try:
        return max(0, int(float(str(value or "0").strip())))
    except (TypeError, ValueError):
        return 0


def _rate_bytes_from_bps(value: Any) -> int:
    bits = _rate_bps(value)
    return bits // 8 + (1 if bits % 8 >= 4 else 0)


def _rate_bps_from_bytes(value: Any) -> int:
    return _rate_bps(value) * 8


def _evp_bytes_to_key(password: bytes, salt: bytes, key_len: int = 32, iv_len: int = 16) -> Tuple[bytes, bytes]:
    material = b""
    previous = b""
    while len(material) < key_len + iv_len:
        previous = hashlib.md5(previous + password + salt).digest()
        material += previous
    return material[:key_len], material[key_len:key_len + iv_len]


def gibberish_aes_encrypt(plain_text: str, password: str = LOGIN_AES_PASSWORD) -> str:
    """Compatible with GibberishAES.enc/OpenSSL salted AES-256-CBC."""
    salt = secrets.token_bytes(8)
    key, iv = _evp_bytes_to_key(password.encode("utf-8"), salt)
    encrypted = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(plain_text.encode("utf-8"), AES.block_size))
    return base64.b64encode(b"Salted__" + salt + encrypted).decode("ascii")


def _stable_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def _wire_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _deep_strip_runtime_fields(value: Any) -> Any:
    if isinstance(value, list):
        return [_deep_strip_runtime_fields(v) for v in value]
    if isinstance(value, dict):
        return {
            k: _deep_strip_runtime_fields(v)
            for k, v in value.items()
            if k not in {"configId", "configTime", "currentTime"}
        }
    return value.strip() if isinstance(value, str) else value


class EncryptedRouterConfigStore:
    """Persist the router password encrypted at rest with AES-GCM."""

    # Historic key material used before per-install keys existed. Kept for
    # decrypt-only migration so existing deployments keep their saved router
    # password across the upgrade; save() re-encrypts it under the current key.
    LEGACY_CONSTANT_KEY = "labprobe-router-config"

    def __init__(self, config_dir: Path):
        self.path = config_dir / "router_eweb.json"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.key = self._resolve_key(config_dir)
        self._legacy_key = hashlib.sha256(self.LEGACY_CONSTANT_KEY.encode("utf-8")).digest()
        self._lock = threading.RLock()

    @staticmethod
    def _resolve_key(config_dir: Path) -> bytes:
        configured = os.environ.get("ROUTER_CONFIG_KEY") or os.environ.get("APP_TOKEN")
        if configured:
            return hashlib.sha256(configured.encode("utf-8")).digest()
        # No key material in the environment: derive the at-rest key from a
        # random per-install key file instead of a public constant, so a leaked
        # router_eweb.json alone stays undecryptable.
        key_path = config_dir / "router_config.key"
        try:
            raw = key_path.read_bytes().strip() if key_path.exists() else b""
            if len(raw) < 32:
                raw = secrets.token_hex(32).encode("ascii")
                key_path.write_bytes(raw)
                try:
                    os.chmod(key_path, 0o600)
                except OSError:
                    pass
            return hashlib.sha256(raw).digest()
        except OSError:
            # Unusable key file: a per-process random key makes saved
            # ciphertext undecryptable after restart (load() already treats
            # that as "no password"), which is safer than a public constant.
            return hashlib.sha256(secrets.token_bytes(32)).digest()

    def _encrypt(self, plain: str) -> Dict[str, str]:
        cipher = AES.new(self.key, AES.MODE_GCM)
        encrypted, tag = cipher.encrypt_and_digest(plain.encode("utf-8"))
        return {
            "nonce": base64.b64encode(cipher.nonce).decode("ascii"),
            "ciphertext": base64.b64encode(encrypted).decode("ascii"),
            "tag": base64.b64encode(tag).decode("ascii"),
        }

    def _decrypt(self, payload: Dict[str, Any]) -> str:
        last_error: Exception = ValueError("empty ciphertext payload")
        for key in (self.key, self._legacy_key):
            try:
                cipher = AES.new(key, AES.MODE_GCM, nonce=base64.b64decode(payload["nonce"]))
                return cipher.decrypt_and_verify(
                    base64.b64decode(payload["ciphertext"]), base64.b64decode(payload["tag"])
                ).decode("utf-8")
            except Exception as error:  # try the next key source
                last_error = error
        raise last_error

    def load(self) -> Dict[str, Any]:
        with self._lock:
            saved: Dict[str, Any] = {}
            if self.path.exists():
                try:
                    saved = json.loads(self.path.read_text(encoding="utf-8"))
                except Exception:
                    saved = {}
            managed = bool(saved.get("managed", False))
            address = _clean_url(
                (os.environ.get("ROUTER_EWEB_URL") if os.environ.get("MULTI_ROUTER_LOCK_EWEB") == "1" else None)
                or (saved.get("address") if managed else os.environ.get("ROUTER_EWEB_URL"))
                or saved.get("address")
                or os.environ.get("ROUTER_EWEB_URL")
                or DEFAULT_ROUTER_URL
            )
            session_seconds = _safe_int(
                (saved.get("sessionSeconds") if managed else os.environ.get("ROUTER_SESSION_TIME"))
                or saved.get("sessionSeconds")
                or os.environ.get("ROUTER_SESSION_TIME"),
                3600,
                600,
                7200,
            )
            password = "" if managed else os.environ.get("ROUTER_EWEB_PASSWORD", "")
            if not password and isinstance(saved.get("passwordEncrypted"), dict):
                try:
                    password = self._decrypt(saved["passwordEncrypted"])
                except Exception:
                    password = ""
            verify_tls_value = (
                saved.get("verifyTls", False)
                if managed
                else os.environ.get("ROUTER_VERIFY_TLS", saved.get("verifyTls", False))
            )
            return {
                "name": str(saved.get("name") or os.environ.get("PRIMARY_ROUTER_NAME") or "").strip(),
                "username": str(saved.get("username") or os.environ.get("ROUTER_USERNAME") or "admin").strip(),
                "address": address,
                "password": password,
                "sessionSeconds": session_seconds,
                "verifyTls": str(verify_tls_value).lower() == "true",
                "managed": managed,
            }

    def save(
        self,
        address: str,
        password: Optional[str],
        session_seconds: int,
        verify_tls: bool = False,
        *,
        username: Optional[str] = None,
        name: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            old = self.load()
            actual_password = old.get("password", "") if password is None else password
            payload = {
                "managed": True,
                "name": str(old.get("name", "") if name is None else name).strip(),
                "username": str(old.get("username", "admin") if username is None else username).strip() or "admin",
                "address": _clean_url(address),
                "sessionSeconds": _safe_int(session_seconds, 3600, 600, 7200),
                "verifyTls": bool(verify_tls),
                "updatedAt": int(time.time()),
                "passwordEncrypted": self._encrypt(actual_password) if actual_password else None,
            }
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            os.chmod(tmp, 0o600)
            tmp.replace(self.path)
            os.chmod(self.path, 0o600)
            return self.load()


@dataclass
class RouterSession:
    sid: str = ""
    auth_token: str = ""
    serial_number: str = ""
    obtained_at: float = 0.0
    session_seconds: int = 3600

    @property
    def valid_locally(self) -> bool:
        # The Hub owns the browser session. Renew it before fewer than five
        # minutes remain, rather than letting a dashboard request race an
        # expiring BE72 eWeb auth token.
        return bool(self.auth_token) and time.time() - self.obtained_at < max(60, self.session_seconds - 300)


class RouterSessionCache:
    """Process-wide eWeb session and cookie cache shared by every Hub caller."""

    def __init__(self):
        self.login_lock = threading.RLock()
        self._config_key = ""
        self._session = RouterSession()
        self._cookies = requests.cookies.RequestsCookieJar()
        self._blocked_config_key = ""
        self._blocked_until = 0.0

    def peek(self, config_key: str) -> RouterSession:
        with self.login_lock:
            return self._session if config_key == self._config_key else RouterSession()

    def restore(self, config_key: str, http: requests.Session) -> RouterSession:
        with self.login_lock:
            http.cookies.clear()
            if config_key != self._config_key:
                return RouterSession()
            http.cookies.update(self._cookies)
            return self._session

    def save(self, config_key: str, session: RouterSession, cookies: Any) -> None:
        with self.login_lock:
            self._config_key = config_key
            self._session = session
            self._cookies = cookies.copy()
            self._blocked_config_key = ""
            self._blocked_until = 0.0

    def block_login(self, config_key: str, seconds: int = AUTH_RETRY_BACKOFF_SECONDS) -> None:
        with self.login_lock:
            self._blocked_config_key = config_key
            self._blocked_until = time.time() + max(1, seconds)

    def retry_after(self, config_key: str) -> int:
        with self.login_lock:
            if config_key != self._blocked_config_key:
                return 0
            return max(0, int(self._blocked_until - time.time() + 0.999))

    def clear(self) -> None:
        with self.login_lock:
            self._config_key = ""
            self._session = RouterSession()
            self._cookies = requests.cookies.RequestsCookieJar()
            self._blocked_config_key = ""
            self._blocked_until = 0.0


GLOBAL_ROUTER_SESSION_CACHE = RouterSessionCache()


class TinyTtlCache:
    def __init__(self):
        self._data: Dict[str, Tuple[float, Any]] = {}
        self._lock = threading.RLock()

    def get(self, key: str, ttl: float) -> Any:
        with self._lock:
            row = self._data.get(key)
            if not row or time.time() - row[0] > ttl:
                return None
            return row[1]

    def put(self, key: str, value: Any) -> Any:
        with self._lock:
            self._data[key] = (time.time(), value)
        return value

    def clear(self, prefix: str = "") -> None:
        with self._lock:
            if not prefix:
                self._data.clear()
            else:
                for key in list(self._data):
                    if key.startswith(prefix):
                        self._data.pop(key, None)


def _ddns_view_unavailable(raw: Any) -> bool:
    if not isinstance(raw, dict) or isinstance(raw.get("entries"), list):
        return False
    code = str(raw.get("rcode") or raw.get("code") or "").strip()
    message = str(raw.get("rmsg") or raw.get("message") or "").lower()
    return code == "03510001" or (
        bool(code) and code not in {"0", "0000"} and ("unavailable" in message or "not support" in message)
    )


def _validated_ddns_view(raw: Any) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    if not isinstance(raw, dict) or not isinstance(raw.get("entries"), list):
        raise RouterRpcError("DDNS entries 响应结构异常", "DDNS_INVALID_RESPONSE", 502)
    rows = []
    seen = set()
    for value in raw["entries"]:
        if not isinstance(value, dict):
            raise RouterRpcError("DDNS entries 包含无效记录", "DDNS_INVALID_RESPONSE", 502)
        record_id = str(value.get("id") or "").strip()
        if not record_id or record_id in seen:
            raise RouterRpcError("DDNS 记录 ID 缺失或重复", "DDNS_INVALID_RESPONSE", 502)
        seen.add(record_id)
        rows.append(dict(value))
    settings = raw.get("settings")
    if not isinstance(settings, dict):
        raise RouterRpcError("DDNS 全局设置响应结构异常", "DDNS_INVALID_RESPONSE", 502)
    return rows, dict(settings)


def _read_ddns_snapshot(client: Any) -> Tuple[str, List[Dict[str, Any]], Dict[str, Any]]:
    view = client.rpc("devSta.get", "ddns_view")
    if not _ddns_view_unavailable(view):
        return "ddns_view", *_validated_ddns_view(view)
    raw = client.rpc("devSta.get", "ddnsCfg")
    rows: Any = raw if isinstance(raw, list) else None
    if isinstance(raw, dict):
        for key in ("list", "services", "records"):
            if key in raw:
                rows = raw[key]
                break
        if rows is None:
            nested = raw.get("data")
            if isinstance(nested, list):
                rows = nested
            elif isinstance(nested, dict):
                for key in ("list", "services", "records"):
                    if key in nested:
                        rows = nested[key]
                        break
        if rows is None and any(key in raw for key in ("service", "serviceId", "service_id", "id", "domain")):
            rows = [raw]
    if not isinstance(rows, list):
        raise RouterRpcError("DDNS 记录响应结构异常", "DDNS_INVALID_RESPONSE", 502)
    result = []
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            raise RouterRpcError("DDNS 包含无效记录", "DDNS_INVALID_RESPONSE", 502)
        record_id = str(row.get("serviceId") or row.get("service_id") or row.get("service") or row.get("id") or "").strip()
        if not record_id or record_id in seen:
            raise RouterRpcError("DDNS 记录 ID 缺失或重复", "DDNS_INVALID_RESPONSE", 502)
        seen.add(record_id)
        result.append(dict(row))
    return "ddnsCfg", result, {}


def _ddns_target(rows: List[Dict[str, Any]], service_id: str, protocol: str) -> Dict[str, Any]:
    if not service_id:
        raise RouterRpcError("DDNS 记录 ID 不能为空", "DDNS_RECORD_ID_REQUIRED", 400)
    fields = ("id",) if protocol == "ddns_view" else ("serviceId", "service_id", "service", "id")
    matches = [row for row in rows if any(str(row.get(field) or "").strip() == service_id for field in fields)]
    if len(matches) != 1:
        code = "DDNS_RECORD_NOT_FOUND" if not matches else "DDNS_RECORD_ID_NOT_UNIQUE"
        message = "未找到要操作的 DDNS 记录" if not matches else "DDNS 记录 ID 不唯一，已停止操作"
        raise RouterRpcError(message, code, 404 if not matches else 409)
    return matches[0]


def _merge_ddns_view_entry(record: Dict[str, Any], password: str, old: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    base = dict(old or {})
    entry = dict(base)
    entry["provider"] = str(record.get("provider") or record.get("service_name") or base.get("provider") or "aliyun.com").strip()
    entry.pop("service_name", None)
    entry["domain"] = str(record.get("domain") or record.get("host") or base.get("domain") or "").strip()
    entry["username"] = str(record.get("username") or record.get("user") or base.get("username") or "").strip()
    enabled = record.get("enabled", record.get("enable", base.get("enabled", True)))
    entry["enabled"] = str(enabled).lower() in ("1", "true", "yes", "on")
    entry["record_type"] = str(record.get("record_type") or record.get("recordType") or base.get("record_type") or "A").strip().upper()
    for key in ("zone", "zone_id", "region", "interface", "txt_template", "txt_family"):
        if key in record:
            entry[key] = record[key]
        elif key in base:
            entry[key] = base[key]
    try:
        entry["external_port"] = int(record.get("external_port", base.get("external_port", 0)) or 0)
    except (TypeError, ValueError):
        entry["external_port"] = 0
    if password:
        entry["password"] = password
    for key in (
        "enable", "serviceId", "service_id", "passwordConfigured", "nativeProtocol",
        "status", "ip", "content", "detected_ip", "last_success", "lastSuccessAt",
        "lastUpdatedAt", "id",
    ):
        entry.pop(key, None)
    if old and old.get("id") is not None:
        entry["id"] = old["id"]
    return entry


def _ensure_ddns_rpc_success(result: Any) -> None:
    if not isinstance(result, dict):
        return
    code = str(result.get("rcode") or result.get("code") or "0")
    if code not in {"0", "0000"}:
        raise RouterRpcError(
            str(result.get("rmsg") or result.get("message") or "路由器拒绝了 DDNS 写入"),
            "DDNS_WRITE_REJECTED",
            409,
        )


class RuijieRouterClient:
    def __init__(self, store: EncryptedRouterConfigStore, logger: Any):
        self.store = store
        self.logger = logger
        self.http = requests.Session()
        self.http.headers.update({
            "Content-Type": "application/json",
            "Accept": "application/json, text/plain, */*",
            "User-Agent": "LabProbe-Hub/0.9.8",
        })
        self.login_lock = GLOBAL_ROUTER_SESSION_CACHE.login_lock
        self.write_lock = threading.RLock()
        self.cache = TinyTtlCache()

    @property
    def config(self) -> Dict[str, Any]:
        return self.store.load()

    def _session_cache_key(self, cfg: Optional[Dict[str, Any]] = None) -> str:
        cfg = cfg or self.config
        identity = "\0".join([
            str(cfg.get("address") or ""),
            str(cfg.get("password") or ""),
            str(bool(cfg.get("verifyTls", False))),
        ])
        return hashlib.sha256(identity.encode("utf-8")).hexdigest()

    @property
    def session(self) -> RouterSession:
        return GLOBAL_ROUTER_SESSION_CACHE.peek(self._session_cache_key())

    @session.setter
    def session(self, value: RouterSession) -> None:
        GLOBAL_ROUTER_SESSION_CACHE.save(self._session_cache_key(), value, self.http.cookies)

    def _save_session_cookies(self, cfg: Optional[Dict[str, Any]] = None) -> None:
        cfg = cfg or self.config
        config_key = self._session_cache_key(cfg)
        session = GLOBAL_ROUTER_SESSION_CACHE.peek(config_key)
        GLOBAL_ROUTER_SESSION_CACHE.save(config_key, session, self.http.cookies)

    def clear_session(self) -> None:
        with self.login_lock:
            GLOBAL_ROUTER_SESSION_CACHE.clear()
            self.http.cookies.clear()

    @staticmethod
    def _extract_token(text: str, name: str) -> str:
        patterns = [
            rf"\bvar\s+{re.escape(name)}\s*=\s*['\"]([^'\"]+)['\"]",
            rf"\b{name}\s*[:=]\s*['\"]([^'\"]+)['\"]",
            rf";{re.escape(name)}=([A-Za-z0-9]+)",
            rf"[?&]{re.escape(name)}=([^&#\s]+)",
        ]
        for pattern in patterns:
            found = re.search(pattern, text or "", re.I)
            if found:
                return found.group(1).strip()
        return ""

    @staticmethod
    def _looks_like_login_page(text: str) -> bool:
        low = (text or "").lower()
        return 'id="password"' in low and 'id="login"' in low and "api/auth" in low

    def login(self, force: bool = False) -> RouterSession:
        with self.login_lock:
            cfg = self.config
            config_key = self._session_cache_key(cfg)
            retry_after = GLOBAL_ROUTER_SESSION_CACHE.retry_after(config_key)
            if not force and retry_after > 0:
                raise RouterAuthExpired(f"Router auth retry paused for {retry_after}s")
            cached_session = GLOBAL_ROUTER_SESSION_CACHE.restore(config_key, self.http)
            if not force and cached_session.valid_locally:
                return cached_session
            if not cfg.get("address") or not cfg.get("password"):
                raise RouterNotConfigured()
            self.http.cookies.clear()
            body = {
                "method": "login",
                "params": {
                    "password": gibberish_aes_encrypt(str(cfg["password"])),
                    "time": str(int(time.time())),
                    "encry": True,
                    "limit": False,
                    "setInit": False,
                },
            }
            try:
                response = self.http.post(
                    cfg["address"] + "/cgi-bin/luci/api/auth",
                    data=_wire_json(body).encode("utf-8"),
                    timeout=(4, 10),
                    verify=cfg["verifyTls"],
                    allow_redirects=True,
                )
            except requests.RequestException as exc:
                raise RouterRpcError(f"无法连接路由器：{exc}", "ROUTER_UNREACHABLE", 502) from exc

            auth_data: Dict[str, Any] = {}
            try:
                auth_root = response.json()
                if isinstance(auth_root, dict):
                    nested = auth_root.get("data")
                    auth_data = nested if isinstance(nested, dict) else auth_root
            except ValueError:
                pass

            candidates: List[requests.Response] = list(response.history) + [response]
            sid = str(auth_data.get("sid") or "").strip()
            auth_token = str(auth_data.get("token") or auth_data.get("auth_token") or auth_data.get("auth") or "").strip()
            serial = str(auth_data.get("sn") or auth_data.get("serialNumber") or "").strip()
            session_seconds = _safe_int(
                auth_data.get("sessiontime") or auth_data.get("sessionTime"),
                cfg["sessionSeconds"],
                600,
                7200,
            )
            for item in candidates:
                auth_token = (
                    auth_token
                    or self._extract_token(item.url, "auth")
                    or self._extract_token(item.headers.get("Location", ""), "auth")
                    or self._extract_token(item.text or "", "token")
                )
                sid = sid or self._extract_token(item.text or "", "sid")
                serial = serial or self._extract_token(item.text or "", "sn")

            response_cookies = {cookie.name: cookie.value for cookie in self.http.cookies}
            serial = serial or str(response_cookies.get("SN") or "").strip()
            if serial:
                sid = sid or str(response_cookies.get(serial) or "").strip()

            if not auth_token:
                self.clear_session()
                raise RouterRpcError("路由器登录失败，请检查管理密码", "LOGIN_FAILED", 401)

            self.session = RouterSession(
                sid=sid,
                auth_token=auth_token,
                serial_number=serial,
                obtained_at=time.time(),
                session_seconds=session_seconds,
            )
            self._set_session_time(cfg["sessionSeconds"])
            self._save_session_cookies(cfg)
            self.logger.info("router eweb login ok address=%s sn=%s session=%ss", cfg["address"], serial or "unknown", cfg["sessionSeconds"])
            return self.session

    def _headers_for(self, payload: Dict[str, Any], session: Optional[RouterSession] = None) -> Dict[str, str]:
        stable = _stable_json(payload)
        wire = _wire_json(payload)
        return {
            "Content-Accept": hashlib.md5((REQUEST_SIGN_SECRET + stable).encode("utf-8")).hexdigest(),
            "Contents-Accept": hashlib.md5((REQUEST_SIGN_SECRET + wire).encode("utf-8")).hexdigest(),
        }

    def _post_api(self, api_path: str, payload: Dict[str, Any], retry_auth: bool = True) -> Any:
        session = self.login()
        cfg = self.config
        auth_token = session.auth_token
        url = cfg["address"] + f"/cgi-bin/luci/api/{api_path}?auth={auth_token}"
        safe_url = cfg["address"] + f"/cgi-bin/luci/api/{api_path}?auth=<redacted>"
        self.logger.debug(
            "router eweb rpc request auth=%s url=%s",
            bool(auth_token),
            safe_url,
        )
        wire = _wire_json(payload)
        try:
            response = self.http.post(
                url,
                data=wire.encode("utf-8"),
                headers=self._headers_for(payload),
                timeout=(4, 15),
                verify=cfg["verifyTls"],
            )
        except requests.Timeout as exc:
            raise RouterRpcError("路由器响应超时", "RPC_TIMEOUT", 504) from exc
        except requests.RequestException as exc:
            raise RouterRpcError(f"路由器请求失败：{exc}", "ROUTER_UNREACHABLE", 502) from exc
        if response.status_code in {401, 403}:
            config_key = self._session_cache_key(cfg)
            with self.login_lock:
                current_session_failed = self.session is session
                if current_session_failed:
                    self.clear_session()
                    if retry_auth:
                        self.login(force=True)
                    else:
                        GLOBAL_ROUTER_SESSION_CACHE.block_login(config_key)
            if retry_auth:
                return self._post_api(api_path, payload, retry_auth=False)
            raise RouterAuthExpired()
        if response.status_code >= 400:
            raise RouterRpcError(f"路由器返回 HTTP {response.status_code}", "RPC_HTTP_ERROR", 502)
        try:
            root = response.json()
        except ValueError as exc:
            if self._looks_like_login_page(response.text):
                raise RouterRpcError(
                    "Router returned a login page without HTTP 401/403",
                    "RPC_INVALID_RESPONSE",
                    502,
                ) from exc
            raise RouterRpcError("路由器返回了无法解析的数据", "RPC_INVALID_RESPONSE", 502) from exc
        if isinstance(root, dict) and root.get("error"):
            message = root["error"].get("message") if isinstance(root["error"], dict) else str(root["error"])
            raise RouterRpcError(message or "路由器拒绝了操作", "RPC_REJECTED", 409)
        return root.get("data") if isinstance(root, dict) and "data" in root else root

    def _set_session_time(self, seconds: int) -> None:
        seconds = _safe_int(seconds, 3600, 600, 7200)
        try:
            self._post_api("common", {"method": "setSessionTime", "params": {"sessiontime": str(seconds)}}, retry_auth=False)
            self.session.session_seconds = seconds
            self.session.obtained_at = time.time()
        except Exception as exc:
            self.logger.warning("router setSessionTime failed: %s", exc)

    def logout(self) -> None:
        if self.session.sid:
            try:
                self._post_api("common", {"method": "logout", "params": {}}, retry_auth=False)
            except Exception:
                pass
        self.clear_session()

    def rpc(self, method: str, module: str, data: Any = None, no_parse: bool = False) -> Any:
        params: Dict[str, Any] = {
            "module": module,
            "noParse": bool(no_parse),
            "async": None,
            "remoteIp": False,
            "device": "pc",
        }
        if data is not None:
            params["data"] = _deep_strip_runtime_fields(data)
        return self._post_api("cmd", {"method": method, "params": params})

    def batch(self, calls: Iterable[Dict[str, Any]]) -> Any:
        rows = []
        for call in calls:
            params: Dict[str, Any] = {
                "module": call["module"],
                "noParse": bool(call.get("noParse", False)),
                "async": None,
                "remoteIp": False,
            }
            if "data" in call:
                params["data"] = _deep_strip_runtime_fields(call["data"])
            rows.append({"method": call["method"], "params": params})
        return self._post_api("cmd", {"method": "cmdArr", "params": {"device": "pc", "params": rows}})

    def cached(self, key: str, ttl: float, loader: Callable[[], Any], force: bool = False) -> Any:
        if not force:
            cached = self.cache.get(key, ttl)
            if cached is not None:
                return cached
        return self.cache.put(key, loader())

    def devices(self, force: bool = False) -> Dict[str, Any]:
        def load() -> Dict[str, Any]:
            raw = self.rpc("devSta.get", "user_list", {"devType": "all", "dataType": "timely"}, no_parse=True)
            if isinstance(raw, str):
                raw = json.loads(raw)
            rows = raw.get("list", []) if isinstance(raw, dict) else []
            strict = strict_terminal_schema(raw)
            normalized = []
            for item in rows:
                if not isinstance(item, dict):
                    continue
                online, presence_state = normalize_terminal_presence(item, strict)
                normalized_item = {
                    **item,
                    "mac": str(item.get("mac") or "").lower(),
                    "ipv4": item.get("userIp") or "",
                    "online": online,
                    "presenceState": presence_state,
                    "offlineAt": item.get("offlinetime") if not online else "",
                }
                upload_value = item.get("uploadBps") if item.get("uploadBps") is not None else item.get("flowUp")
                download_value = item.get("downloadBps") if item.get("downloadBps") is not None else item.get("flowDown")
                if upload_value is None and item.get("realtimeUpBytes") is not None:
                    upload_value = _rate_bps_from_bytes(item.get("realtimeUpBytes"))
                if download_value is None and item.get("realtimeDownBytes") is not None:
                    download_value = _rate_bps_from_bytes(item.get("realtimeDownBytes"))
                if upload_value is not None:
                    upload_bps = _rate_bps(upload_value)
                    normalized_item["uploadBps"] = upload_bps
                    normalized_item["realtimeUpBytes"] = (
                        _rate_bps(item.get("realtimeUpBytes"))
                        if item.get("realtimeUpBytes") is not None
                        else _rate_bytes_from_bps(upload_bps)
                    )
                if download_value is not None:
                    download_bps = _rate_bps(download_value)
                    normalized_item["downloadBps"] = download_bps
                    normalized_item["realtimeDownBytes"] = (
                        _rate_bps(item.get("realtimeDownBytes"))
                        if item.get("realtimeDownBytes") is not None
                        else _rate_bytes_from_bps(download_bps)
                    )
                connection_value = item.get("connectionCount") if item.get("connectionCount") is not None else item.get("flow_cnt")
                if connection_value is not None:
                    normalized_item["connectionCount"] = _rate_bps(connection_value)
                normalized.append(normalized_item)
            counts = terminal_presence_counts(normalized)
            return {"items": normalized, "total": int(raw.get("total") or len(normalized)), "updatedAt": int(time.time()), **counts}
        return self.cached("devices", 3.0, load, force)

    def dashboard(self, force: bool = False) -> Dict[str, Any]:
        def load() -> Dict[str, Any]:
            def optional(loader: Callable[[], Any], fallback: Any) -> Any:
                try:
                    return loader()
                except RouterRpcError as exc:
                    self.logger.debug("router dashboard optional RPC failed: %s", exc)
                    return fallback

            overview = self.batch([
                {"method": "acConfig.get", "module": "network_group", "noParse": True},
                {"method": "devSta.get", "module": "ap_list", "noParse": True},
                {"method": "devSta.get", "module": "esw_neighbor", "noParse": True},
                {
                    "method": "devSta.get",
                    "module": "neighbor",
                    "noParse": True,
                    "data": {"product": "GW_RGOS"},
                },
            ])
            overview_values = overview if isinstance(overview, list) else []

            network = optional(lambda: self.rpc("devConfig.get", "network"), {})
            wan = optional(lambda: self.batch([
                {"method": "devSta.get", "module": "ipinfo", "noParse": True},
                {"method": "devSta.get", "module": "networkConnect", "data": {"ifname": "list"}},
            ]), [])
            wan_values = wan if isinstance(wan, list) else []
            wireless = optional(lambda: self.batch([
                {"method": "acConfig.get", "module": "wireless"},
                {"method": "devSta.get", "module": "rcgame"},
            ]), [])
            wireless_values = wireless if isinstance(wireless, list) else []
            port_status = optional(lambda: self.rpc("devSta.get", "port_status"), {})

            return {
                "networkGroup": overview_values[0] if len(overview_values) > 0 else None,
                "apList": overview_values[1] if len(overview_values) > 1 else None,
                "eswNeighbor": overview_values[2] if len(overview_values) > 2 else None,
                "neighbor": overview_values[3] if len(overview_values) > 3 else None,
                "network": network,
                "ipinfo": wan_values[0] if len(wan_values) > 0 else None,
                "networkConnect": wan_values[1] if len(wan_values) > 1 else None,
                "wireless": wireless_values[0] if len(wireless_values) > 0 else None,
                "rcgame": wireless_values[1] if len(wireless_values) > 1 else None,
                "portStatus": port_status,
                "updatedAt": int(time.time()),
            }
        return self.cached("dashboard", 3.0, load, force)

    def firewall(self, force: bool = False) -> Dict[str, Any]:
        def load() -> Dict[str, Any]:
            data = self.batch([
                {"method": "devConfig.get", "module": "ip_firewall"},
                {"method": "devSta.get", "module": "ip_firewall"},
            ])
            config = data[0] if isinstance(data, list) and len(data) > 0 and isinstance(data[0], dict) else {}
            stats = data[1] if isinstance(data, list) and len(data) > 1 and isinstance(data[1], dict) else {}
            stat_map = {str(row.get("uuid")): row for row in stats.get("list", []) if isinstance(row, dict)}
            rules = []
            for rule in config.get("list", []) if isinstance(config.get("list"), list) else []:
                if isinstance(rule, dict):
                    rules.append({**rule, "stats": stat_map.get(str(rule.get("uuid")), {"packets": 0, "bytes": 0})})
            return {**config, "list": rules, "updatedAt": int(time.time())}
        return self.cached("firewall", 5.0, load, force)

    def native_port_mapping(self, force: bool = False) -> Dict[str, Any]:
        def load() -> Dict[str, Any]:
            raw = self.rpc("devConfig.get", "port_mapping")
            return raw if isinstance(raw, dict) else {"portMapping": raw if isinstance(raw, list) else []}
        return self.cached("native-portmap", 15.0, load, force)

    def upnp(self, force: bool = False) -> Dict[str, Any]:
        def load() -> Dict[str, Any]:
            raw = self.rpc("devSta.get", "upnp")
            return raw if isinstance(raw, dict) else {}
        return self.cached("upnp", 10.0, load, force)

    def ddns(self, force: bool = False) -> Dict[str, Any]:
        def load() -> Dict[str, Any]:
            protocol, rows, settings = _read_ddns_snapshot(self)
            if protocol == "ddns_view":
                try:
                    status_raw = self.rpc("devSta.get", "ddns_status")
                except Exception:
                    status_raw = None
                rows = merge_ddns_status(rows, status_raw)
            clean = []
            for row in rows:
                item = {**row}
                item["password"] = ""
                item["passwordConfigured"] = bool(row.get("password") or row.get("credential_set"))
                item["nativeProtocol"] = protocol
                if protocol == "ddns_view":
                    item["serviceId"] = str(row.get("id") or "")
                else:
                    item["serviceId"] = str(row.get("serviceId") or row.get("service_id") or row.get("service") or row.get("id") or "")
                clean.append(item)
            result = {"list": clean, "services": clean, "nativeProtocol": protocol}
            if protocol == "ddns_view":
                result["settings"] = settings
            return result
        return self.cached("ddns", 15.0, load, force)


class RouterController:
    def __init__(self, client: RuijieRouterClient):
        self.client = client

    def write_and_verify(self, cache_prefix: str, write: Callable[[], Any], read: Callable[[], Any]) -> Dict[str, Any]:
        with self.client.write_lock:
            write_result = write()
            self.client.cache.clear(cache_prefix)
            current = read()
            return {"ok": True, "writeResult": write_result, "data": current, "verifiedAt": int(time.time())}

    def mutate_ddns(
        self,
        action: str,
        body: Dict[str, Any],
        password: str,
        service_id: str = "",
    ) -> Dict[str, Any]:
        with self.client.write_lock:
            protocol, rows, settings = _read_ddns_snapshot(self.client)
            if protocol == "ddns_view":
                before_ids = {str(row["id"]) for row in rows}
                target = None
                if action in {"update", "delete"}:
                    target = _ddns_target(rows, service_id, protocol)
                if action == "add":
                    rows.append(_merge_ddns_view_entry(body, password))
                elif action == "update":
                    merged = _merge_ddns_view_entry(body, password, target)
                    target.clear()
                    target.update(merged)
                elif action == "delete":
                    rows.remove(target)
                else:
                    raise RouterRpcError("不支持的 DDNS 操作", "DDNS_INVALID_ACTION", 400)
                result = self.client.rpc("devSta.set", "ddns", {"entries": rows, "settings": settings})
                _ensure_ddns_rpc_success(result)
                self.client.cache.clear("ddns")
                current = self.client.ddns(True)
                current_ids = {str(row.get("serviceId") or "") for row in current["list"]}
                verified = (
                    len(current_ids) == len(before_ids) + 1 and before_ids.issubset(current_ids)
                    if action == "add"
                    else service_id in current_ids if action == "update" else service_id not in current_ids
                )
                if not verified:
                    raise RouterRpcError("DDNS 写入回读验证失败", "DDNS_WRITE_VERIFY_FAILED", 502)
                return current

            if action == "add":
                result = self.client.rpc("devSta.add", "ddnsCfg", {**body, "password": password})
            elif action == "update":
                target = _ddns_target(rows, service_id, protocol)
                merged = {**target, **body}
                merged["service"] = str(target.get("service") or target.get("serviceId") or target.get("service_id") or target.get("id") or service_id)
                if not password:
                    merged["password"] = target.get("password", "")
                enabled = body.get("enabled", body.get("enable", target.get("enabled", target.get("enable", "1"))))
                merged["enabled"] = "1" if str(enabled).lower() in ("1", "true", "yes") else "0"
                for key in ("enable", "status", "ip", "passwordConfigured", "nativeProtocol", "serviceId", "service_id"):
                    merged.pop(key, None)
                result = self.client.rpc("devSta.update", "ddnsCfg", {"data": [merged]})
            elif action == "delete":
                target = _ddns_target(rows, service_id, protocol)
                del_id = target.get("service") or target.get("id") or target.get("serviceId") or target.get("service_id") or service_id
                result = self.client.rpc("devSta.del", "ddnsCfg", {"data": [del_id]})
            else:
                raise RouterRpcError("不支持的 DDNS 操作", "DDNS_INVALID_ACTION", 400)
            _ensure_ddns_rpc_success(result)
            self.client.cache.clear("ddns")
            return self.client.ddns(True)

    def mutate_ddns_response(
        self,
        action: str,
        body: Dict[str, Any],
        password: str,
        service_id: str = "",
    ) -> Dict[str, Any]:
        current = self.mutate_ddns(action, body, password, service_id)
        return {"ok": True, "writeResult": current, "data": current, "verifiedAt": int(time.time())}


def _json_error(exc: Exception):
    if isinstance(exc, RouterRpcError):
        return jsonify({"ok": False, "error": exc.code, "message": str(exc)}), exc.http_status
    return jsonify({"ok": False, "error": "INTERNAL_ERROR", "message": str(exc)}), 500


def create_router_blueprint(check_app_token: Callable[[], bool], logger: Any, config_dir: Path) -> Blueprint:
    store = EncryptedRouterConfigStore(config_dir)
    client = RuijieRouterClient(store, logger)
    controller = RouterController(client)
    bp = Blueprint("router_rpc", __name__, url_prefix="/api/router")

    @bp.before_request
    def _authorize():
        if not check_app_token():
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        return None

    @bp.errorhandler(Exception)
    def _handle(error: Exception):
        logger.warning("router api error path=%s type=%s message=%s", request.path, type(error).__name__, error)
        return _json_error(error)

    @bp.get("/config")
    def get_config():
        cfg = client.config
        return jsonify({
            "ok": True,
            "address": cfg.get("address", ""),
            "passwordConfigured": bool(cfg.get("password")),
            "sessionSeconds": cfg.get("sessionSeconds", 3600),
            "verifyTls": cfg.get("verifyTls", False),
            "sessionActive": client.session.valid_locally,
            "serialNumber": client.session.serial_number,
        })

    @bp.put("/config")
    def put_config():
        body = request.get_json(silent=True) or {}
        address = body.get("address") or client.config.get("address") or DEFAULT_ROUTER_URL
        password = body.get("password") if "password" in body else None
        seconds = _safe_int(body.get("sessionSeconds"), client.config.get("sessionSeconds", 3600), 600, 7200)
        cfg = store.save(address, password, seconds, bool(body.get("verifyTls", False)))
        client.clear_session()
        if bool(body.get("test", True)):
            client.login()
        return jsonify({
            "ok": True,
            "address": cfg["address"],
            "passwordConfigured": bool(cfg["password"]),
            "sessionSeconds": cfg["sessionSeconds"],
            "sessionActive": client.session.valid_locally,
            "serialNumber": client.session.serial_number,
        })

    @bp.post("/session/test")
    def test_session():
        session = client.login()
        return jsonify({"ok": True, "serialNumber": session.serial_number, "sessionSeconds": session.session_seconds})

    @bp.post("/session/logout")
    def logout_session():
        client.logout()
        return jsonify({"ok": True})

    @bp.get("/capabilities")
    def capabilities():
        configured = bool(client.config.get("password"))
        return jsonify({
            "ok": True,
            "apiVersion": HUB_ROUTER_API_VERSION,
            "configured": configured,
            "features": firmware_features(client.config.get("name", ""), configured),
        })

    @bp.get("/dashboard")
    def dashboard():
        return jsonify({"ok": True, "data": client.dashboard(request.args.get("force") == "1")})

    @bp.get("/devices")
    def devices():
        return jsonify({"ok": True, "data": client.devices(request.args.get("force") == "1")})

    @bp.get("/firewall")
    def firewall_get():
        return jsonify({"ok": True, "data": client.firewall(request.args.get("force") == "1")})

    @bp.post("/firewall/rules")
    def firewall_add():
        body = request.get_json(silent=True) or {}
        return jsonify(controller.write_and_verify(
            "firewall",
            lambda: client.rpc("devConfig.add", "ip_firewall", {"list": [body]}),
            lambda: client.firewall(True),
        ))

    @bp.put("/firewall/rules/<uuid>")
    def firewall_update(uuid: str):
        body = request.get_json(silent=True) or {}
        body["uuid"] = uuid
        return jsonify(controller.write_and_verify(
            "firewall",
            lambda: client.rpc("devConfig.update", "ip_firewall", {"list": [body]}),
            lambda: client.firewall(True),
        ))

    @bp.patch("/firewall/rules/<uuid>/enabled")
    def firewall_enabled(uuid: str):
        enabled = "1" if bool((request.get_json(silent=True) or {}).get("enabled")) else "0"
        return jsonify(controller.write_and_verify(
            "firewall",
            lambda: client.rpc("devConfig.update", "ip_firewall", {"list": [{"uuid": uuid, "enable": enabled}]}),
            lambda: client.firewall(True),
        ))

    @bp.delete("/firewall/rules/<uuid>")
    def firewall_delete(uuid: str):
        return jsonify(controller.write_and_verify(
            "firewall",
            lambda: client.rpc("devConfig.del", "ip_firewall", {"uuid": [uuid]}),
            lambda: client.firewall(True),
        ))

    @bp.post("/firewall/reorder")
    def firewall_reorder():
        body = request.get_json(silent=True) or {}
        scope = str(body.get("scope") or "")
        allowed = {"inbound_ipv4", "inbound_ipv6", "outbound_ipv4", "outbound_ipv6", "forward_ipv4", "forward_ipv6"}
        if scope not in allowed:
            raise RouterRpcError("防火墙排序范围无效", "INVALID_SCOPE", 400)
        uuids = [str(v) for v in body.get("uuids", []) if str(v)]
        return jsonify(controller.write_and_verify(
            "firewall",
            lambda: client.rpc("devConfig.update", "ip_firewall", {"op": "reorder", "scope": scope, "uuids": uuids}),
            lambda: client.firewall(True),
        ))

    @bp.get("/port-mapping")
    def port_mapping_get():
        return jsonify({"ok": True, "data": client.native_port_mapping(request.args.get("force") == "1")})

    @bp.post("/port-mapping")
    def port_mapping_add():
        body = request.get_json(silent=True) or {}
        return jsonify(controller.write_and_verify(
            "native-portmap",
            lambda: client.rpc("devConfig.add", "port_mapping", {"list": [body]}),
            lambda: client.native_port_mapping(True),
        ))

    @bp.put("/port-mapping/<path:rule_name>")
    def port_mapping_update(rule_name: str):
        body = request.get_json(silent=True) or {}
        latest = client.native_port_mapping(True)
        rows = latest.get("portMapping") or latest.get("list") or []
        old = next((row for row in rows if isinstance(row, dict) and str(row.get("ruleName")) == rule_name), None)
        if old is None:
            raise RouterRpcError("端口映射规则不存在", "RULE_NOT_FOUND", 404)
        return jsonify(controller.write_and_verify(
            "native-portmap",
            lambda: client.rpc("devConfig.update", "port_mapping", {"old": old, "new": body}),
            lambda: client.native_port_mapping(True),
        ))

    @bp.delete("/port-mapping/<path:rule_name>")
    def port_mapping_delete(rule_name: str):
        return jsonify(controller.write_and_verify(
            "native-portmap",
            lambda: client.rpc("devConfig.del", "port_mapping", {"ruleName": [rule_name]}),
            lambda: client.native_port_mapping(True),
        ))

    @bp.get("/upnp")
    def upnp_get():
        return jsonify({"ok": True, "data": client.upnp(request.args.get("force") == "1")})

    @bp.put("/upnp")
    def upnp_put():
        body = request.get_json(silent=True) or {}
        latest = client.upnp(True)
        payload = {
            "enable_upnp": "true" if bool(body.get("enabled")) else "false",
            "upnpds": latest.get("upnpds") or [],
            "upnp_line": str(latest.get("upnp_line") or "1"),
            "wan": str(body.get("wan") or latest.get("wan") or "AUTO").upper(),
        }
        return jsonify(controller.write_and_verify(
            "upnp",
            lambda: client.rpc("devSta.set", "upnp", payload),
            lambda: client.upnp(True),
        ))

    @bp.get("/ddns")
    def ddns_get():
        return jsonify({"ok": True, "data": client.ddns(request.args.get("force") == "1")})

    @bp.post("/ddns")
    def ddns_add():
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            raise RouterRpcError("DDNS 请求体必须是对象", "DDNS_INVALID_REQUEST", 400)
        return jsonify(controller.mutate_ddns_response("add", body, str(body.get("password") or "")))

    @bp.put("/ddns/<service_id>")
    def ddns_update(service_id: str):
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            raise RouterRpcError("DDNS 请求体必须是对象", "DDNS_INVALID_REQUEST", 400)
        return jsonify(controller.mutate_ddns_response("update", body, str(body.get("password") or ""), service_id))

    @bp.delete("/ddns/<service_id>")
    def ddns_delete(service_id: str):
        return jsonify(controller.mutate_ddns_response("delete", {}, "", service_id))

    @bp.get("/diagnostic")
    def diagnostic_get():
        return jsonify({"ok": True, "data": client.rpc("devSta.get", "dev_diag")})

    @bp.post("/diagnostic")
    def diagnostic_start():
        client.rpc("devSta.set", "dev_diag", {"user": "eweb", "action": "start"})
        return jsonify({"ok": True, "message": "诊断已启动", "startedAt": int(time.time())})

    return bp
