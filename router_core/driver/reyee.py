"""Reyee/Ruijie Router Driver.

Supports dual modes:
1. Native Mode: Powered directly by ReyeeRpcClient & ReyeeSessionManager.
2. Adapter Mode: Compatible wrapper over legacy RuijieRouterClient.
"""

import json
import re
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from .base import RouterDriver
from router_core.ddns_status import merge_ddns_status
from router_core.driver.reyee_rpc import ReyeeRpcClient
from router_core.driver.reyee_session import ReyeeSessionManager
from router_core.errors import RouterRpcExecutionError, RouterValidationError, from_legacy_error
from router_core.wan import build_wan_inventory
from router_core.terminal_presence import normalize_terminal_presence, strict_terminal_schema
from router_capabilities import firmware_features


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


class ReyeeEWebDriver(RouterDriver):
    """Router Driver for Reyee eWeb OS router hardware."""

    def __init__(
        self,
        client: Optional[Any] = None,
        controller: Optional[Any] = None,
        rpc_client: Optional[ReyeeRpcClient] = None,
        cache: Optional[Any] = None,
    ):
        self._legacy_client = client
        self._legacy_controller = controller
        self._rpc_client = rpc_client
        self.cache = cache
        self.write_lock = threading.RLock()
        self._rpc_lock = threading.RLock()

    @property
    def legacy_client(self) -> Optional[Any]:
        return self._legacy_client

    @property
    def rpc_client(self) -> Optional[ReyeeRpcClient]:
        return self._rpc_client

    # --- Capabilities & Status ---

    @property
    def config(self) -> Dict[str, Any]:
        if self._rpc_client:
            mgr = self._rpc_client.session_manager
            return {
                "address": getattr(mgr, "address", ""),
                "password": getattr(mgr, "password", ""),
                "verifyTls": getattr(mgr, "verify_tls", False),
                "sessionSeconds": getattr(mgr, "session_seconds", 3600),
            }
        if self._legacy_client:
            return getattr(self._legacy_client, "config", {})
        return {}

    @property
    def session(self) -> Any:
        if self._rpc_client:
            return getattr(self._rpc_client.session_manager, "_session", None)
        if self._legacy_client:
            return getattr(self._legacy_client, "session", None)
        return None

    @property
    def http(self) -> Any:
        if self._rpc_client:
            return self._rpc_client.session_manager.http_session
        if self._legacy_client:
            return getattr(self._legacy_client, "http", getattr(self._legacy_client, "_http", None))
        return None

    def login(self, force: bool = False) -> Any:
        if self._rpc_client:
            return self._rpc_client.session_manager.get_session(force=force)
        if self._legacy_client and hasattr(self._legacy_client, "login"):
            return self._legacy_client.login(force=force)
        return None

    def ensure_authenticated(self, force: bool = False) -> bool:
        try:
            return bool(self.login(force=force))
        except Exception:
            return False

    def _cached(self, key: str, ttl: float, loader: Callable[[], Any], force: bool = False) -> Any:
        if self.cache is None:
            return loader()
        return self.cache.get_or_fetch(key, loader, ttl=ttl, force=force)

    def _invalidate(self, prefix: str) -> None:
        if self.cache is not None:
            self.cache.invalidate(prefix)

    @staticmethod
    def _unwrap_json(value: Any) -> Any:
        current = value
        for _ in range(6):
            if isinstance(current, str):
                text = current.strip()
                if text.startswith(("{", "[")):
                    current = json.loads(text)
                    continue
            break
        return current

    def get_capabilities(self) -> Dict[str, Any]:
        try:
            if self._legacy_client and hasattr(self._legacy_client, "capabilities"):
                result = self._legacy_client.capabilities()
                cfg = getattr(self._legacy_client, "config", {}) or {}
                result["features"] = firmware_features(cfg.get("name", ""), bool(result.get("configured", True)))
                return result
            if self._legacy_client:
                cfg = getattr(self._legacy_client, "config", {})
                configured = bool(cfg.get("address")) if cfg else True
            elif self._rpc_client:
                mgr = self._rpc_client.session_manager
                has_address = bool(getattr(mgr, "address", ""))
                has_pass = bool(getattr(mgr, "password", "")) if hasattr(mgr, "password") and not isinstance(getattr(mgr, "password"), type(lambda: None)) else bool(getattr(mgr, "password", "default"))
                configured = has_address and has_pass
            else:
                configured = False

            name = cfg.get("name", "") if self._legacy_client else ""
            return {"configured": configured, "features": firmware_features(name, configured)}
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    def get_status(self) -> Dict[str, Any]:
        try:
            if self._legacy_client:
                if hasattr(self._legacy_client, "status"):
                    return self._legacy_client.status()
                if hasattr(self._legacy_client, "get_status"):
                    return self._legacy_client.get_status()
                session = getattr(self._legacy_client, "session", None)
                connected = bool(session and getattr(session, "sid", None) and getattr(session, "valid_locally", False))
                cfg = getattr(self._legacy_client, "config", {})
                configured = bool(cfg.get("address")) if cfg else True
                return {
                    "configured": configured,
                    "state": "connected" if connected else ("syncing" if configured else "unconfigured"),
                    "connected": connected,
                    "sessionConnected": connected,
                    "dataAvailable": connected,
                    "message": "路由连接正常" if connected else ("正在准备路由控制数据" if configured else "尚未配置路由器管理地址和密码"),
                    "errorCode": "" if configured else "ROUTER_NOT_CONFIGURED",
                    "lastSuccessAt": int(getattr(session, "obtained_at", 0) * 1000) if session else 0,
                }
            elif self._rpc_client:
                mgr = self._rpc_client.session_manager
                has_address = bool(getattr(mgr, "address", ""))
                # If password is non-empty or mock default
                pwd = getattr(mgr, "password", None)
                has_pass = bool(pwd) if (pwd is not None and not isinstance(pwd, type(lambda: None))) else True
                configured = has_address and has_pass
                valid = bool(mgr.is_valid())
                return {
                    "configured": configured,
                    "state": "connected" if valid else ("syncing" if configured else "unconfigured"),
                    "connected": valid,
                    "sessionConnected": valid,
                    "dataAvailable": valid,
                    "message": "路由连接正常" if valid else ("正在准备路由控制数据" if configured else "尚未配置路由器管理地址和密码"),
                    "errorCode": "" if configured else "ROUTER_NOT_CONFIGURED",
                    "lastSuccessAt": 0,
                }
            return {
                "configured": False,
                "state": "unconfigured",
                "connected": False,
                "sessionConnected": False,
                "dataAvailable": False,
                "message": "尚未配置路由器管理地址和密码",
                "errorCode": "ROUTER_NOT_CONFIGURED",
                "lastSuccessAt": 0,
            }
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    # --- Dashboard & Devices ---

    def get_dashboard(self, force: bool = False) -> Dict[str, Any]:
        if self._legacy_client and hasattr(self._legacy_client, "dashboard"):
            try:
                dashboard = self._legacy_client.dashboard(force=force)
                if isinstance(dashboard, dict):
                    inventory = build_wan_inventory(dashboard)
                    return {**dashboard, "wanInventory": inventory, "wans": inventory["wans"]}
                return dashboard
            except Exception:
                pass
        if not self._rpc_client:
            return {}

        def load() -> Dict[str, Any]:
            def optional(loader: Callable[[], Any], fallback: Any) -> Any:
                try:
                    return loader()
                except Exception:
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
                {"method": "devSta.get", "module": "ipinfo6", "noParse": True},
                {"method": "devSta.get", "module": "flow", "data": {"func": "interface_info"}, "noParse": True},
            ]), [])
            wireless = optional(lambda: self.batch([
                {"method": "acConfig.get", "module": "wireless"},
                {"method": "devSta.get", "module": "rcgame"},
            ]), [])
            wan_values = wan if isinstance(wan, list) else []
            wireless_values = wireless if isinstance(wireless, list) else []
            result = {
                "networkGroup": overview_values[0] if len(overview_values) > 0 else None,
                "apList": overview_values[1] if len(overview_values) > 1 else None,
                "eswNeighbor": overview_values[2] if len(overview_values) > 2 else None,
                "neighbor": overview_values[3] if len(overview_values) > 3 else None,
                "network": network,
                "ipinfo": wan_values[0] if len(wan_values) > 0 else None,
                "networkConnect": wan_values[1] if len(wan_values) > 1 else None,
                "ipinfo6": wan_values[2] if len(wan_values) > 2 else None,
                "flowAudit": wan_values[3] if len(wan_values) > 3 else None,
                "wireless": wireless_values[0] if len(wireless_values) > 0 else None,
                "rcgame": wireless_values[1] if len(wireless_values) > 1 else None,
                "portStatus": optional(lambda: self.rpc("devSta.get", "port_status"), {}),
                "updatedAt": int(time.time()),
            }

            # The authenticated router WebSocket is the authoritative source
            # for fast/slow telemetry. Keep it in the same raw dashboard shape
            # consumed by RouterRpcCompatibilitySync instead of maintaining a
            # second projection or polling the router for realtime values.
            monitor = getattr(self, "router_ws_monitor", None)
            if monitor is not None and hasattr(monitor, "snapshot"):
                try:
                    snapshot = monitor.snapshot()
                    if isinstance(snapshot, dict):
                        for key in ("static", "slow", "fast", "recent_wan", "daily_wan", "wsStatus"):
                            if key in snapshot:
                                result[key] = snapshot[key]
                except Exception:
                    pass
            inventory = build_wan_inventory(result)
            result["wanInventory"] = inventory
            result["wans"] = inventory["wans"]
            return result

        return self._cached("dashboard", 3.0, load, force)

    def get_wans(self, force: bool = False) -> Dict[str, Any]:
        try:
            # WAN inventory is a configuration/capability snapshot, not the realtime feed.
            # Dashboard/WSS telemetry retains its own independent refresh path.
            return self._cached("wans", 120.0, lambda: build_wan_inventory(self.get_dashboard(force=force)), force)
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    def get_devices(self, force: bool = False) -> List[Dict[str, Any]]:
        try:
            if self._legacy_client and hasattr(self._legacy_client, "devices"):
                res = self._legacy_client.devices(force=force)
                if isinstance(res, list):
                    return res
                if isinstance(res, dict) and "devices" in res:
                    return res["devices"]
                return []
            if self._rpc_client:
                def load() -> List[Dict[str, Any]]:
                    raw = self._unwrap_json(self.rpc(
                        "devSta.get",
                        "user_list",
                        {"devType": "all", "dataType": "timely"},
                        no_parse=True,
                    ))
                    rows = raw.get("list", []) if isinstance(raw, dict) else []
                    strict = strict_terminal_schema(raw)
                    result: List[Dict[str, Any]] = []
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
                        result.append(normalized_item)
                    return result
                return self._cached("devices", 2.0, load, force)
            return []
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    # --- Native Port Mapping ---

    _PORT_MAPPING_WAN_SRC = {"all": "", "wan": "wan", "wan1": "wan1"}

    @classmethod
    def _port_mapping_payload(cls, rule: Dict[str, Any]) -> Dict[str, Any]:
        payload = dict(rule)
        wan_id = str(payload.get("wanId") or "").strip().lower()
        if wan_id:
            if wan_id not in cls._PORT_MAPPING_WAN_SRC:
                raise RouterValidationError("不支持的端口映射线路", "PORT_MAPPING_WAN_UNSUPPORTED")
            payload["src"] = cls._PORT_MAPPING_WAN_SRC[wan_id]
        payload.pop("wanId", None)
        return payload

    @classmethod
    def _port_mapping_wan_id(cls, row: Dict[str, Any]) -> str:
        src = str(row.get("src") or "").strip().lower()
        return next((wan_id for wan_id, value in cls._PORT_MAPPING_WAN_SRC.items() if value == src), "")

    @classmethod
    def _normalize_port_mapping_response(cls, raw: Any) -> Dict[str, Any]:
        if isinstance(raw, list):
            return {"portMapping": cls._normalize_port_mapping_response({"portMapping": raw})["portMapping"]}
        if not isinstance(raw, dict):
            raise RouterRpcExecutionError("端口映射响应结构异常", "PORT_MAPPING_INVALID_RESPONSE", 502)
        result = dict(raw)
        rows = result.get("portMapping") or result.get("list")
        if isinstance(rows, list):
            normalized = []
            for row in rows:
                if isinstance(row, dict):
                    item = dict(row)
                    item["wanId"] = cls._port_mapping_wan_id(item)
                    normalized.append(item)
                else:
                    normalized.append(row)
            result["portMapping"] = normalized
            if "list" in result:
                result["list"] = normalized
        return result

    def _write_and_read(self, prefix: str, write: Callable[[], Any], read: Callable[[], Dict[str, Any]]) -> Dict[str, Any]:
        with self.write_lock:
            write()
            self._invalidate(prefix)
            return read()

    def get_port_mappings(self, force: bool = False) -> Dict[str, Any]:
        try:
            if self._legacy_client and hasattr(self._legacy_client, "native_port_mapping"):
                return self._normalize_port_mapping_response(self._legacy_client.native_port_mapping(force=force))
            if self._rpc_client:
                return self._cached(
                    "native-portmap",
                    15.0,
                    lambda: self._normalize_port_mapping_response(self.rpc("devConfig.get", "port_mapping")),
                    force,
                )
            raise NotImplementedError("native_port_mapping not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    def add_port_mapping(self, rule: Dict[str, Any]) -> Dict[str, Any]:
        try:
            payload = self._port_mapping_payload(rule)
            if self._legacy_client and hasattr(self._legacy_client, "add_native_port_mapping"):
                return self._normalize_port_mapping_response(self._legacy_client.add_native_port_mapping(payload))
            if self._rpc_client:
                return self._write_and_read(
                    "native-portmap",
                    lambda: self.rpc("devConfig.add", "port_mapping", {"list": [payload]}),
                    lambda: self.get_port_mappings(force=True),
                )
            raise NotImplementedError("add_native_port_mapping not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    def update_port_mapping(self, old_name: str, rule: Dict[str, Any]) -> Dict[str, Any]:
        try:
            payload = self._port_mapping_payload(rule)
            if self._legacy_client and hasattr(self._legacy_client, "update_native_port_mapping"):
                return self._normalize_port_mapping_response(self._legacy_client.update_native_port_mapping(old_name, payload))
            if self._rpc_client:
                latest = self.get_port_mappings(force=True)
                rows = latest.get("portMapping") or latest.get("list") or []
                old = next(
                    (row for row in rows if isinstance(row, dict) and str(row.get("ruleName")) == old_name),
                    None,
                )
                if old is None:
                    raise ValueError("Router native port mapping rule does not exist")
                old = dict(old)
                old.pop("wanId", None)
                return self._write_and_read(
                    "native-portmap",
                    lambda: self.rpc("devConfig.update", "port_mapping", {"old": old, "new": payload}),
                    lambda: self.get_port_mappings(force=True),
                )
            raise NotImplementedError("update_native_port_mapping not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    def delete_port_mapping(self, rule_name: str) -> Dict[str, Any]:
        try:
            if self._legacy_client and hasattr(self._legacy_client, "delete_native_port_mapping"):
                return self._legacy_client.delete_native_port_mapping(rule_name)
            if self._rpc_client:
                return self._write_and_read(
                    "native-portmap",
                    lambda: self.rpc("devConfig.del", "port_mapping", {"ruleName": [rule_name]}),
                    lambda: self.get_port_mappings(force=True),
                )
            raise NotImplementedError("delete_native_port_mapping not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    # --- UPnP ---

    _UPNP_WANS = {"auto", "wan", "wan1"}

    @classmethod
    def _upnp_wan(cls, value: Any, fallback: str = "AUTO") -> str:
        wan = str(value or fallback).strip().lower()
        if wan not in cls._UPNP_WANS and not re.fullmatch(r"[a-z0-9_.:-]{1,64}", wan):
            raise RouterValidationError("不支持的 UPnP 线路", "UPNP_WAN_UNSUPPORTED")
        return wan

    @classmethod
    def _normalize_upnp_response(cls, raw: Any) -> Dict[str, Any]:
        if not isinstance(raw, dict):
            raise RouterRpcExecutionError("UPnP 响应结构异常", "UPNP_INVALID_RESPONSE", 502)
        result = dict(raw)
        wan = cls._upnp_wan(result.get("wan"), "AUTO")
        result["wan"] = wan.upper()
        result["wanId"] = wan
        return result

    def get_upnp(self, force: bool = False) -> Dict[str, Any]:
        try:
            if self._legacy_client and hasattr(self._legacy_client, "upnp"):
                return self._normalize_upnp_response(self._legacy_client.upnp(force=force))
            if self._rpc_client:
                return self._cached("upnp", 10.0, lambda: self._normalize_upnp_response(self.rpc("devSta.get", "upnp")), force)
            raise NotImplementedError("upnp not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    def set_upnp(self, enabled: bool, wan: str) -> Dict[str, Any]:
        try:
            wan_value = self._upnp_wan(wan)
            if self._legacy_client and hasattr(self._legacy_client, "set_upnp"):
                return self._normalize_upnp_response(self._legacy_client.set_upnp(enabled, wan_value))
            if self._rpc_client:
                latest = self.get_upnp(force=True)
                payload = {
                    "enable_upnp": "true" if enabled else "false",
                    "upnpds": latest.get("upnpds") or [],
                    "upnp_line": str(latest.get("upnp_line") or "1"),
                    "wan": wan_value,
                }
                return self._write_and_read(
                    "upnp",
                    lambda: self.rpc("devSta.set", "upnp", payload),
                    lambda: self.get_upnp(force=True),
                )
            raise NotImplementedError("set_upnp not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    # --- Firewall ---

    @staticmethod
    def _firewall_interfaces(network: Dict[str, Any]) -> List[str]:
        names: List[str] = []
        wans = network.get("wan") if isinstance(network, dict) else []
        if isinstance(wans, list):
            for index, _row in enumerate(wans):
                names.append("wan" if index == 0 else f"wan{index}")
        lans = network.get("lan") if isinstance(network, dict) else []
        if isinstance(lans, list):
            for index, row in enumerate(lans):
                if index == 0:
                    names.append("lan")
                else:
                    vlan = str(row.get("vlanid") or "").strip() if isinstance(row, dict) else ""
                    names.append(f"lan_{vlan}" if vlan.isdigit() else f"lan_{index}")
        return list(dict.fromkeys(names))

    def get_firewall(self, force: bool = False) -> Dict[str, Any]:
        try:
            if self._legacy_client and hasattr(self._legacy_client, "firewall"):
                return self._legacy_client.firewall(force=force)
            if self._rpc_client:
                def load() -> Dict[str, Any]:
                    data = self.batch([
                        {"method": "devConfig.get", "module": "ip_firewall"},
                        {"method": "devSta.get", "module": "ip_firewall"},
                    ])
                    config = data[0] if isinstance(data, list) and len(data) > 0 and isinstance(data[0], dict) else {}
                    stats = data[1] if isinstance(data, list) and len(data) > 1 and isinstance(data[1], dict) else {}
                    try:
                        network = self.rpc("devConfig.get", "network")
                    except Exception:
                        network = {}
                    stat_map = {
                        str(row.get("uuid")): row
                        for row in stats.get("list", [])
                        if isinstance(row, dict)
                    }
                    rules = [
                        {**rule, "stats": stat_map.get(str(rule.get("uuid")), {"packets": 0, "bytes": 0})}
                        for rule in config.get("list", [])
                        if isinstance(rule, dict)
                    ]
                    return {**config, "list": rules, "interfaces": self._firewall_interfaces(network), "updatedAt": int(time.time())}
                return self._cached("firewall", 5.0, load, force)
            raise NotImplementedError("firewall not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    def add_firewall_rule(self, rule: Dict[str, Any]) -> Dict[str, Any]:
        try:
            if self._legacy_client and hasattr(self._legacy_client, "add_firewall_rule"):
                return self._legacy_client.add_firewall_rule(rule)
            if self._rpc_client:
                return self._write_and_read(
                    "firewall",
                    lambda: self.rpc("devConfig.add", "ip_firewall", {"list": [rule]}),
                    lambda: self.get_firewall(force=True),
                )
            raise NotImplementedError("add_firewall_rule not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    def update_firewall_rule(self, uuid: str, rule: Dict[str, Any]) -> Dict[str, Any]:
        try:
            if self._legacy_client and hasattr(self._legacy_client, "update_firewall_rule"):
                return self._legacy_client.update_firewall_rule(uuid, rule)
            if self._rpc_client:
                payload = {**rule, "uuid": uuid}
                return self._write_and_read(
                    "firewall",
                    lambda: self.rpc("devConfig.update", "ip_firewall", {"list": [payload]}),
                    lambda: self.get_firewall(force=True),
                )
            raise NotImplementedError("update_firewall_rule not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    def set_firewall_rule_enabled(self, uuid: str, enabled: bool) -> Dict[str, Any]:
        try:
            if self._legacy_client and hasattr(self._legacy_client, "set_firewall_rule_enabled"):
                return self._legacy_client.set_firewall_rule_enabled(uuid, enabled)
            if self._rpc_client:
                return self._write_and_read(
                    "firewall",
                    lambda: self.rpc(
                        "devConfig.update",
                        "ip_firewall",
                        {"list": [{"uuid": uuid, "enable": "1" if enabled else "0"}]},
                    ),
                    lambda: self.get_firewall(force=True),
                )
            raise NotImplementedError("set_firewall_rule_enabled not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    def delete_firewall_rule(self, uuid: str) -> Dict[str, Any]:
        try:
            if self._legacy_client and hasattr(self._legacy_client, "delete_firewall_rule"):
                return self._legacy_client.delete_firewall_rule(uuid)
            if self._rpc_client:
                return self._write_and_read(
                    "firewall",
                    lambda: self.rpc("devConfig.del", "ip_firewall", {"uuid": [uuid]}),
                    lambda: self.get_firewall(force=True),
                )
            raise NotImplementedError("delete_firewall_rule not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    def reorder_firewall_rules(self, scope: str, uuids: List[str]) -> Dict[str, Any]:
        try:
            if self._legacy_client and hasattr(self._legacy_client, "reorder_firewall_rules"):
                return self._legacy_client.reorder_firewall_rules(scope, uuids)
            if self._rpc_client:
                return self._write_and_read(
                    "firewall",
                    lambda: self.rpc(
                        "devConfig.update",
                        "ip_firewall",
                        {"op": "reorder", "scope": scope, "uuids": uuids},
                    ),
                    lambda: self.get_firewall(force=True),
                )
            raise NotImplementedError("reorder_firewall_rules not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    # --- DDNS ---

    # 固件有两套原生 DDNS 协议：老固件把记录放在 devSta.get ddnsCfg，
    # BE72Pro 新固件由 ufplugin ddns_view 暴露 entries，ddnsCfg 恒为空。
    # 运行期探测一次并记住，后续查询/写入都走同一协议，避免读新写旧。
    _DDNS_PROTOCOL_UNKNOWN = ""
    _DDNS_PROTOCOL_VIEW = "ddns_view"
    _DDNS_PROTOCOL_CFG = "ddnsCfg"
    _DDNS_WANS = {"wan", "wan1"}

    @classmethod
    def _ddns_payload(cls, record: Dict[str, Any]) -> Dict[str, Any]:
        payload = dict(record)
        wan_id = str(payload.get("wanId") or "").strip().lower()
        if wan_id:
            if wan_id not in cls._DDNS_WANS:
                raise RouterValidationError("不支持的 DDNS 线路", "DDNS_WAN_UNSUPPORTED")
            payload["interface"] = wan_id
        payload.pop("wanId", None)
        return payload

    @classmethod
    def _ddns_wan_id(cls, row: Dict[str, Any]) -> str:
        interface = str(row.get("interface") or row.get("iface") or "wan").strip().lower()
        return interface if interface in cls._DDNS_WANS else ""

    @staticmethod
    def _validated_ddns_view(raw: Any) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        if not isinstance(raw, dict) or not isinstance(raw.get("entries"), list):
            raise RouterRpcExecutionError("DDNS entries 响应结构异常", "DDNS_INVALID_RESPONSE", 502)
        rows: List[Dict[str, Any]] = []
        seen = set()
        for value in raw["entries"]:
            if not isinstance(value, dict):
                raise RouterRpcExecutionError("DDNS entries 包含无效记录", "DDNS_INVALID_RESPONSE", 502)
            record_id = str(value.get("id") or "").strip()
            if not record_id or record_id in seen:
                raise RouterRpcExecutionError("DDNS 记录 ID 缺失或重复", "DDNS_INVALID_RESPONSE", 502)
            seen.add(record_id)
            rows.append(dict(value))
        settings = raw.get("settings")
        if not isinstance(settings, dict):
            raise RouterRpcExecutionError("DDNS 全局设置响应结构异常", "DDNS_INVALID_RESPONSE", 502)
        return rows, dict(settings)

    @staticmethod
    def _ddns_view_unavailable(raw: Any) -> bool:
        if isinstance(raw, list):
            return True
        if not isinstance(raw, dict) or isinstance(raw.get("entries"), list):
            return False
        if not raw:
            return True
        if any(key in raw for key in ("list", "services", "records", "service", "domain", "service_name")):
            return True
        code = str(raw.get("rcode") or raw.get("code") or "").strip()
        message = str(raw.get("rmsg") or raw.get("message") or "").lower()
        return code == "03510001" or (
            bool(code) and code not in {"0", "0000"} and ("unavailable" in message or "not support" in message)
        )

    def _ddns_protocol(self, force: bool = False) -> str:
        cached = getattr(self, "_ddns_protocol_value", self._DDNS_PROTOCOL_UNKNOWN)
        if cached and not force:
            return cached
        raw = self._unwrap_json(self.rpc("devSta.get", "ddns_view"))
        if isinstance(raw, dict) and "entries" in raw:
            _, settings = self._validated_ddns_view(raw)
            self._ddns_protocol_value = self._DDNS_PROTOCOL_VIEW
            self._ddns_view_settings = settings
            return self._DDNS_PROTOCOL_VIEW
        if self._ddns_view_unavailable(raw):
            self._ddns_protocol_value = self._DDNS_PROTOCOL_CFG
            self._ddns_view_settings = {}
            return self._DDNS_PROTOCOL_CFG
        raise RouterRpcExecutionError("DDNS 协议探测响应结构异常", "DDNS_INVALID_RESPONSE", 502)

    def _get_raw_ddns_rows(self, protocol: Optional[str] = None) -> List[Dict[str, Any]]:
        protocol = protocol or self._ddns_protocol()
        if protocol == self._DDNS_PROTOCOL_VIEW:
            raw = self._unwrap_json(self.rpc("devSta.get", "ddns_view"))
            rows, settings = self._validated_ddns_view(raw)
            self._ddns_view_settings = settings
            return rows

        raw_res = self.rpc("devSta.get", "ddnsCfg")
        raw = self._unwrap_json(raw_res)
        rows: Any = None
        if isinstance(raw, list):
            rows = raw
        elif isinstance(raw, dict):
            for key in ("list", "services", "records"):
                if key in raw:
                    rows = raw[key]
                    break
            if rows is None:
                nested = self._unwrap_json(raw.get("data"))
                if isinstance(nested, list):
                    rows = nested
                elif isinstance(nested, dict):
                    for key in ("list", "services", "records"):
                        if key in nested:
                            rows = nested[key]
                            break
            if rows is None and ("service" in raw or "domain" in raw or "service_name" in raw):
                rows = [raw]
        if not isinstance(rows, list):
            raise RouterRpcExecutionError("DDNS 记录响应结构异常", "DDNS_INVALID_RESPONSE", 502)
        result = []
        for row in rows:
            if not isinstance(row, dict):
                raise RouterRpcExecutionError("DDNS 包含无效记录", "DDNS_INVALID_RESPONSE", 502)
            result.append(dict(row))
        return result

    def get_ddns(self, force: bool = False) -> Dict[str, Any]:
        try:
            if self._legacy_client and hasattr(self._legacy_client, "ddns"):
                return self._legacy_client.ddns(force=force)
            if self._rpc_client:
                def load() -> Dict[str, Any]:
                    protocol = self._ddns_protocol(force=force)
                    rows = self._get_raw_ddns_rows(protocol)
                    if protocol == self._DDNS_PROTOCOL_VIEW:
                        try:
                            status_raw = self._unwrap_json(self.rpc("devSta.get", "ddns_status"))
                        except Exception:
                            status_raw = None
                        rows = merge_ddns_status(rows, status_raw)
                    clean_rows = []
                    for row in rows:
                        item = dict(row)
                        domain = str(item.get("domain") or item.get("host") or "").strip()
                        raw_service = str(item.get("service") or "").strip()
                        service_name = str(
                            item.get("service_name")
                            or item.get("provider")
                            or item.get("providerName")
                            or raw_service
                            or "aliyun.com"
                        ).strip()
                        service_id = str(
                            item.get("id")
                            if protocol == self._DDNS_PROTOCOL_VIEW
                            else item.get("serviceId") or item.get("service_id") or item.get("id") or raw_service
                            or ""
                        ).strip()
                        if not service_id:
                            raise RouterRpcExecutionError("DDNS 记录缺少唯一 ID", "DDNS_INVALID_RESPONSE", 502)
                        item["serviceId"] = service_id
                        item["service_name"] = service_name
                        item["provider"] = service_name
                        item["domain"] = domain
                        item["nativeProtocol"] = protocol
                        item["wanId"] = self._ddns_wan_id(item)
                        # ddns_view 里 enabled 是布尔，老 ddnsCfg 是 "0"/"1"。
                        # 老协议保持原字符串契约，避免破坏既有客户端与测试。
                        if protocol == self._DDNS_PROTOCOL_VIEW:
                            raw_enabled = item.get("enabled", item.get("enable", True))
                            item["enabled"] = str(raw_enabled).lower() in ("1", "true", "yes", "on")
                        item["passwordConfigured"] = bool(
                            item.get("password") or item.get("credential_set") or item.get("passwordConfigured")
                        )
                        item["password"] = ""
                        clean_rows.append(item)
                    ids = [str(row["serviceId"]) for row in clean_rows]
                    if len(ids) != len(set(ids)):
                        raise RouterRpcExecutionError("DDNS 记录 ID 重复", "DDNS_INVALID_RESPONSE", 502)
                    result: Dict[str, Any] = {
                        "list": clean_rows,
                        "services": clean_rows,
                        "nativeProtocol": protocol,
                    }
                    settings = getattr(self, "_ddns_view_settings", None)
                    if protocol == self._DDNS_PROTOCOL_VIEW and isinstance(settings, dict):
                        result["settings"] = settings
                    return result
                return self._cached("ddns", 15.0, load, force)
            raise NotImplementedError("ddns not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    def _ddns_view_entry(
        self,
        record: Dict[str, Any],
        password: str,
        old: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """把 APP 的 DDNS 字段映射成固件 ddns_view 的一条 entry。"""
        base = dict(old or {})
        entry = dict(base)
        entry["provider"] = str(
            record.get("provider") or record.get("service_name") or base.get("provider") or "aliyun.com"
        ).strip()
        entry.pop("service_name", None)
        entry["domain"] = str(record.get("domain") or record.get("host") or base.get("domain") or "").strip()
        entry["username"] = str(record.get("username") or record.get("user") or base.get("username") or "").strip()
        enabled_raw = record.get("enabled", record.get("enable", base.get("enabled", True)))
        entry["enabled"] = str(enabled_raw).lower() in ("1", "true", "yes", "on")
        record_type = str(
            record.get("record_type") or record.get("recordType") or base.get("record_type") or "A"
        ).strip().upper()
        entry["record_type"] = record_type
        for key in ("zone", "zone_id", "region", "interface", "txt_template", "txt_family"):
            if key in record:
                entry[key] = record[key]
            elif base.get(key) is not None:
                entry[key] = base[key]
        port = record.get("external_port", base.get("external_port", 0))
        try:
            entry["external_port"] = int(port or 0)
        except (TypeError, ValueError):
            entry["external_port"] = 0
        if password:
            entry["password"] = password
        # APP/HTTP 契约字段不能透传到固件 RPC；记录 ID 只允许来自原记录。
        for key in (
            "enable", "serviceId", "service_id", "passwordConfigured", "nativeProtocol",
            "status", "ip", "content", "detected_ip", "last_success", "lastSuccessAt",
            "lastUpdatedAt", "wanId", "id",
        ):
            entry.pop(key, None)
        if old and old.get("id") is not None:
            entry["id"] = old["id"]
        return entry

    @staticmethod
    def _ddns_target(rows: List[Dict[str, Any]], service_id: str, protocol: str) -> Dict[str, Any]:
        if not service_id:
            raise RouterValidationError("DDNS 记录 ID 不能为空", "DDNS_RECORD_ID_REQUIRED")
        fields = ("id",) if protocol == ReyeeEWebDriver._DDNS_PROTOCOL_VIEW else ("serviceId", "service_id", "service", "id")
        matches = [
            row for row in rows
            if any(str(row.get(field) or "").strip() == service_id for field in fields)
        ]
        if len(matches) != 1:
            code = "DDNS_RECORD_NOT_FOUND" if not matches else "DDNS_RECORD_ID_NOT_UNIQUE"
            message = "未找到要操作的 DDNS 记录" if not matches else "DDNS 记录 ID 不唯一，已停止操作"
            raise RouterValidationError(message, code)
        return matches[0]

    @staticmethod
    def _ensure_ddns_rpc_success(result: Any) -> None:
        if not isinstance(result, dict):
            return
        code = str(result.get("rcode") or result.get("code") or "0")
        if code not in {"0", "0000"}:
            raise RouterRpcExecutionError(
                str(result.get("rmsg") or result.get("message") or "路由器拒绝了 DDNS 写入"),
                "DDNS_WRITE_REJECTED",
                409,
            )

    def _write_ddns_view(
        self,
        action: str,
        record: Dict[str, Any],
        password: str,
        service_id: str,
    ) -> Dict[str, Any]:
        with self.write_lock:
            if self._ddns_protocol(force=True) != self._DDNS_PROTOCOL_VIEW:
                raise RouterRpcExecutionError("DDNS 协议已变化，已停止写入", "DDNS_PROTOCOL_CHANGED", 409)
            raw = self._unwrap_json(self.rpc("devSta.get", "ddns_view"))
            rows, settings = self._validated_ddns_view(raw)
            before_ids = {str(row["id"]) for row in rows}
            target = None
            if action in {"update", "delete"}:
                target = self._ddns_target(rows, service_id, self._DDNS_PROTOCOL_VIEW)
            if action == "add":
                rows.append(self._ddns_view_entry(record, password))
            elif action == "update":
                merged = self._ddns_view_entry(record, password, old=target)
                target.clear()
                target.update(merged)
            elif action == "delete":
                rows.remove(target)
            else:
                raise NotImplementedError(f"unsupported ddns_view action: {action}")

            result = self.rpc("devSta.set", "ddns", data={"entries": rows, "settings": settings})
            self._ensure_ddns_rpc_success(result)
            self._invalidate("ddns")
            current = self.get_ddns(force=True)
            current_ids = {str(row["serviceId"]) for row in current["list"]}
            verified = (
                len(current_ids) == len(before_ids) + 1 and before_ids.issubset(current_ids)
                if action == "add"
                else service_id in current_ids if action == "update" else service_id not in current_ids
            )
            if not verified:
                raise RouterRpcExecutionError("DDNS 写入回读验证失败", "DDNS_WRITE_VERIFY_FAILED", 502)
            return current

    def add_ddns(self, record: Dict[str, Any], password: str) -> Dict[str, Any]:
        try:
            record = self._ddns_payload(record)
            if self._legacy_client and hasattr(self._legacy_client, "add_ddns"):
                return self._legacy_client.add_ddns(record, password)
            if self._rpc_client:
                if self._ddns_protocol(force=True) == self._DDNS_PROTOCOL_VIEW:
                    return self._write_ddns_view("add", record, password, service_id="")
                payload = {**record, "password": password}
                enabled_raw = payload.get("enable") if "enable" in payload else payload.get("enabled")
                if enabled_raw is not None:
                    payload["enabled"] = "1" if str(enabled_raw).lower() in ("1", "true", "yes") else "0"
                    payload.pop("enable", None)
                return self._write_and_read(
                    "ddns",
                    lambda: self.rpc("devSta.add", "ddnsCfg", data=payload),
                    lambda: self.get_ddns(),
                )
            raise NotImplementedError("add_ddns not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    def update_ddns(self, service_id: str, record: Dict[str, Any], password: Optional[str]) -> Dict[str, Any]:
        try:
            record = self._ddns_payload(record)
            if self._legacy_client and hasattr(self._legacy_client, "update_ddns"):
                return self._legacy_client.update_ddns(service_id, record, password)
            if self._rpc_client:
                with self.write_lock:
                    protocol = self._ddns_protocol(force=True)
                    if protocol == self._DDNS_PROTOCOL_VIEW:
                        return self._write_ddns_view("update", record, password or "", service_id)
                    raw_rows = self._get_raw_ddns_rows(protocol)
                    old = self._ddns_target(raw_rows, service_id, protocol)

                    enable_raw = record.get("enable") if "enable" in record else record.get("enabled")
                    if enable_raw is not None:
                        enable_val = "1" if str(enable_raw).lower() in ("1", "true", "yes") else "0"
                    else:
                        old_enabled = old.get("enabled") if "enabled" in old else old.get("enable", "1")
                        enable_val = "1" if str(old_enabled).lower() in ("1", "true", "yes") else "0"

                    service_val = str(
                        old.get("service")
                        or old.get("serviceId")
                        or old.get("id")
                        or service_id
                    ).strip()
                    service_name_val = str(
                        record.get("service_name")
                        or record.get("provider")
                        or old.get("service_name")
                        or old.get("provider")
                        or old.get("service")
                        or "aliyun.com"
                    ).strip()
                    domain_val = str(record.get("domain") or record.get("host") or old.get("domain") or old.get("host") or "").strip()
                    user_val = str(record.get("username") or record.get("user") or old.get("username") or old.get("user") or "").strip()
                    pass_val = password if password else old.get("password", "")
                    use_ipv6_raw = record.get("use_ipv6") if "use_ipv6" in record else record.get("useIpv6", old.get("use_ipv6", "1"))
                    use_ipv6_val = "1" if str(use_ipv6_raw).lower() in ("1", "true", "yes") else "0"
                    iface_val = str(record.get("interface") or record.get("iface") or old.get("interface") or "wan").strip()

                    merged = {
                        **old,
                        **record,
                        "service": service_val,
                        "service_name": service_name_val,
                        "domain": domain_val,
                        "username": user_val,
                        "password": pass_val,
                        "enabled": enable_val,
                        "use_ipv6": use_ipv6_val,
                        "interface": iface_val,
                    }
                    merged.pop("enable", None)
                    merged.pop("status", None)
                    merged.pop("ip", None)
                    merged.pop("passwordConfigured", None)
                    merged.pop("serviceId", None)
                    merged.pop("wanId", None)

                    def do_update():
                        self.rpc("devSta.update", "ddnsCfg", {"data": [merged]})

                    return self._write_and_read(
                        "ddns",
                        do_update,
                        lambda: self.get_ddns(),
                    )
            raise NotImplementedError("update_ddns not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    def delete_ddns(self, service_id: str) -> Dict[str, Any]:
        try:
            if self._legacy_client and hasattr(self._legacy_client, "delete_ddns"):
                return self._legacy_client.delete_ddns(service_id)
            if self._rpc_client:
                with self.write_lock:
                    protocol = self._ddns_protocol(force=True)
                    if protocol == self._DDNS_PROTOCOL_VIEW:
                        return self._write_ddns_view("delete", {}, "", service_id)
                    raw_rows = self._get_raw_ddns_rows(protocol)
                    target = self._ddns_target(raw_rows, service_id, protocol)
                    del_id = target.get("service") or target.get("id") or service_id

                    def do_delete():
                        self.rpc("devSta.del", "ddnsCfg", {"data": [del_id]})

                    return self._write_and_read(
                        "ddns",
                        do_delete,
                        lambda: self.get_ddns(),
                    )
            raise NotImplementedError("delete_ddns not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    # --- IPv6 ---

    def get_ipv6_status(self, wan_id: Optional[str] = None) -> Dict[str, Any]:
        try:
            if self._legacy_client and hasattr(self._legacy_client, "ipv6_status"):
                return self._legacy_client.ipv6_status()
            if self._rpc_client:
                from router.ipv6.mapper import map_status
                return map_status(self.rpc("devSta.get", "ipinfo6"), wan_id).to_dict()
            raise NotImplementedError("ipv6_status not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    def get_ipv6_config(self, wan_id: Optional[str] = None) -> Dict[str, Any]:
        try:
            if self._legacy_client and hasattr(self._legacy_client, "ipv6_config"):
                return self._legacy_client.ipv6_config()
            if self._rpc_client:
                from router.ipv6.mapper import map_config
                return map_config(self.rpc("devConfig.get", "network6"), wan_id).to_dict()
            raise NotImplementedError("ipv6_config not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    def get_dhcpv6_clients(self) -> Dict[str, Any]:
        try:
            if self._legacy_client and hasattr(self._legacy_client, "dhcpv6_clients"):
                return self._legacy_client.dhcpv6_clients()
            if self._rpc_client:
                from router.ipv6.mapper import map_clients
                rows = map_clients(self.rpc(
                    "devSta.get",
                    "dhcp_lease6",
                    {"index": 1, "size": 100, "macaddr": ""},
                ))
                clients = [row.to_dict() for row in rows]
                return {"clients": clients, "total": len(clients)}
            raise NotImplementedError("dhcpv6_clients not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    def save_ipv6_config(self, config: Dict[str, Any]) -> Dict[str, Any]:
        try:
            if self._legacy_client and hasattr(self._legacy_client, "save_ipv6_config"):
                return self._legacy_client.save_ipv6_config(config)
            if self._rpc_client:
                from router.ipv6.mapper import map_config, merge_config
                with self.write_lock:
                    current = self.rpc("devConfig.get", "network6")
                    wan_id = str(config.get("wanId") or "") if isinstance(config, dict) else ""
                    payload = merge_config(current, config, wan_id)
                    self.rpc("devConfig.set", "network6", payload)
                    verified = self.rpc("devConfig.get", "network6")
                return map_config(verified, wan_id).to_dict()
            raise NotImplementedError("save_ipv6_config not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    # --- Diagnostic ---

    def get_diagnostic(self) -> Dict[str, Any]:
        try:
            if self._legacy_client and hasattr(self._legacy_client, "diagnostic"):
                return self._legacy_client.diagnostic()
            if self._rpc_client:
                return self.rpc("devSta.get", "dev_diag")
            raise NotImplementedError("diagnostic not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    def start_diagnostic(self) -> Dict[str, Any]:
        try:
            if self._legacy_client and hasattr(self._legacy_client, "start_diagnostic"):
                return self._legacy_client.start_diagnostic()
            if self._rpc_client:
                self.rpc("devSta.set", "dev_diag", {"user": "eweb", "action": "start"})
                return self.rpc("devSta.get", "dev_diag")
            raise NotImplementedError("start_diagnostic not available")
        except Exception as exc:
            raise from_legacy_error(exc) from exc

    # --- Compatibility Aliases for Extension Services ---
    def dashboard(self, force: bool = False) -> Dict[str, Any]:
        return self.get_dashboard(force=force)

    def devices(self, force: bool = False) -> Dict[str, Any]:
        rows = self.get_devices(force=force)
        return {"items": rows, "total": len(rows)}

    def status(self, probe: bool = False) -> Dict[str, Any]:
        return self.get_status()

    def get_status_summary(self) -> Dict[str, Any]:
        return self.get_status()

    def firewall(self, force: bool = False) -> Dict[str, Any]:
        return self.get_firewall(force=force)

    def native_port_mapping(self, force: bool = False) -> Dict[str, Any]:
        return self.get_port_mappings(force=force)

    def ddns(self, force: bool = False) -> Dict[str, Any]:
        return self.get_ddns(force=force)

    def upnp(self, force: bool = False) -> Dict[str, Any]:
        return self.get_upnp(force=force)

    def rpc(
        self,
        method: str,
        module: str = "",
        data: Any = None,
        no_parse: bool = False,
        params: Any = None,
        **kwargs: Any,
    ) -> Any:
        if self._rpc_client:
            with self._rpc_lock:
                return self._rpc_client.rpc(
                    method=method,
                    module=module,
                    data=data,
                    no_parse=no_parse,
                    params=params,
                    **kwargs,
                )
        if self._legacy_client and hasattr(self._legacy_client, "rpc"):
            return self._legacy_client.rpc(
                method,
                module,
                data=data,
                no_parse=no_parse,
                **kwargs,
            )
        raise NotImplementedError("rpc execution not available")

    def batch(self, calls: Any) -> Any:
        if self._rpc_client:
            with self._rpc_lock:
                return self._rpc_client.batch(calls)
        if self._legacy_client and hasattr(self._legacy_client, "batch"):
            return self._legacy_client.batch(calls)
        raise NotImplementedError("batch execution not available")

