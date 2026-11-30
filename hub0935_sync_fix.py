"""Hub 0.9.35 device synchronization and router WebSocket corrections.

The router eWeb ``/ws`` stream is not a Webhook.  It already pushes ``fast``
frames continuously and closes the connection when Hub sends the unsupported
application message ``{"action":"keepalive"}``.  The replacement receiver is
therefore passive and relies on the existing fast-frame stall watchdog.

Device persistence also has one writer.  LabRelay's ``/hook/ruijie/devices`` is
the normal durable authority.  Hub's five-second router poll remains a live WSS
view only and cannot overwrite the durable archive.  The one-minute snapshot
endpoint is retained as a fallback only when the Relay hook has genuinely gone
stale.
"""
from __future__ import annotations

import json
import ssl
import threading
import time
from types import MethodType
from typing import Any, Dict, List, Optional

import websocket
from flask import jsonify, request

import router_fast_watchdog_patch
import router_ws_patch


HOOK_FALLBACK_GRACE_SECONDS = 35


class DeviceSnapshotIngestQueue:
    """Keep only the newest snapshot while one durable ingest runs."""

    def __init__(self, ingest, logger, on_success=None, on_error=None):
        self._ingest = ingest
        self._logger = logger
        self._on_success = on_success
        self._on_error = on_error
        self._condition = threading.Condition()
        self._pending = None
        self._generation = 0
        self._processed_generation = 0
        self._last_submitted_at = 0.0
        self._last_processed_at = 0.0
        self._last_error = ""
        self._running = False
        self._closed = False
        self._thread = threading.Thread(
            target=self._run,
            name="device-snapshot-ingest",
            daemon=True,
        )
        self._thread.start()

    def submit(self, source: str, payload: Any) -> int:
        with self._condition:
            if self._closed:
                raise RuntimeError("device snapshot ingest queue is closed")
            self._pending = (source, payload)
            self._generation += 1
            self._last_submitted_at = time.time()
            self._condition.notify()
            return self._generation

    def status(self) -> Dict[str, Any]:
        with self._condition:
            return {
                "pending": self._pending is not None,
                "running": self._running,
                "generation": self._generation,
                "processedGeneration": self._processed_generation,
                "lastSubmittedAt": self._last_submitted_at,
                "lastProcessedAt": self._last_processed_at,
                "lastError": self._last_error,
                "workerAlive": self._thread.is_alive(),
            }

    def close(self) -> None:
        with self._condition:
            self._closed = True
            self._condition.notify()

    def _run(self) -> None:
        while True:
            with self._condition:
                while self._pending is None and not self._closed:
                    self._condition.wait()
                if self._closed and self._pending is None:
                    return
                source, payload = self._pending
                generation = self._generation
                self._pending = None
                self._running = True
            try:
                result = self._ingest(payload)
            except Exception as exc:
                with self._condition:
                    self._last_error = str(exc)
                if self._on_error is not None:
                    try:
                        self._on_error(source, generation, exc)
                    except Exception as callback_error:
                        self._logger.warning("device snapshot error callback failed: %s", callback_error)
            else:
                with self._condition:
                    self._processed_generation = generation
                    self._last_processed_at = time.time()
                    self._last_error = ""
                if self._on_success is not None:
                    try:
                        self._on_success(source, generation, result)
                    except Exception as callback_error:
                        self._logger.warning("device snapshot success callback failed: %s", callback_error)
            finally:
                with self._condition:
                    self._running = False


def _run_router_connection_without_app_keepalive(
    self: Any,
    ws_url: str,
    origin: str,
    cookie: str,
    verify_tls: bool,
    hostname: str,
) -> None:
    """Receive native router frames without sending an unsupported JSON action."""
    sslopt = None
    if ws_url.startswith("wss://") and not verify_tls:
        sslopt = {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    ws = websocket.create_connection(
        ws_url,
        timeout=6,
        origin=origin,
        cookie=cookie or None,
        sslopt=sslopt or {},
        http_no_proxy=[hostname] if hostname else None,
        enable_multithread=True,
    )
    ws.settimeout(router_fast_watchdog_patch.FAST_SOCKET_POLL_SECONDS)
    connected_at = time.time()
    self._set_connected(True, ws_url)
    try:
        while not self._stop.is_set():
            try:
                raw = ws.recv()
            except websocket.WebSocketTimeoutException:
                if router_fast_watchdog_patch._fast_stream_stalled(
                    self,
                    connected_at,
                    time.time(),
                ):
                    self._set_connected(
                        False,
                        ws_url,
                        "router fast stream stalled; reconnecting",
                    )
                    return
                continue
            if raw is None or raw == "":
                raise RuntimeError("router websocket closed")
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8", errors="replace")
            try:
                message = json.loads(raw)
            except (TypeError, ValueError):
                continue
            if isinstance(message, dict):
                self._dispatch_message(message)
    finally:
        try:
            ws.close()
        except Exception:
            pass


def install_router_ws_passive_fix() -> None:
    """Install after the fast-watchdog patch and before its monitor is created."""
    monitor_class = router_ws_patch.RouterWebSocketMonitor
    if getattr(monitor_class, "_labprobe_passive_fast_stream_fix", False):
        return
    monitor_class._run_connection = _run_router_connection_without_app_keepalive
    monitor_class._labprobe_passive_fast_stream_fix = True


def _patch_live_history_to_memory_only(hub: Any) -> None:
    history = getattr(hub, "DURABLE_DEVICE_HISTORY", None)
    if history is None or getattr(history, "_live_poll_memory_only", False):
        return
    original_ingest = history.ingest

    def ingest(
        self: Any,
        payload: Any,
        *,
        prepared_online: Optional[List[Dict[str, Any]]] = None,
        prepared_total: Optional[int] = None,
    ) -> Dict[str, Any]:
        # ``prepared_online`` is supplied only by RouterDeviceLiveSync.  That
        # five-second lane may publish a live WSS frame but must never rewrite
        # DEVICES_FILE, the archive, transition events, rollups or revisions.
        if prepared_online is not None:
            rows = [row for row in prepared_online if isinstance(row, dict)]
            return {
                "accepted": True,
                "liveOnly": True,
                "persisted": False,
                "onlineDeviceCount": len(rows),
                "total": max(len(rows), int(prepared_total or 0)),
                "updatedAt": hub.now_str(),
            }
        return original_ingest(payload)

    history.ingest = MethodType(ingest, history)
    history._live_poll_memory_only = True


def install_hub0935_device_sync_fix(hub: Any) -> None:
    """Make the Relay hook authoritative and expose independent channel health."""
    if getattr(hub, "HUB0935_DEVICE_SYNC_FIXED", False):
        return
    history = getattr(hub, "DURABLE_DEVICE_HISTORY", None)
    if history is None:
        raise RuntimeError("DurableDeviceHistory must be installed first")

    _patch_live_history_to_memory_only(hub)
    state_lock = threading.RLock()
    source_state: Dict[str, Any] = {
        "lastHookEpoch": 0,
        "lastHookAt": "",
        "lastHookPersistedEpoch": 0,
        "lastHookPersistedAt": "",
        "lastFallbackEpoch": 0,
        "lastFallbackAt": "",
        "lastFallbackPersistedEpoch": 0,
        "lastFallbackPersistedAt": "",
        "lastSnapshotError": "",
    }

    def mark_source(kind: str) -> None:
        now = int(time.time())
        with state_lock:
            if kind == "hook":
                source_state["lastHookEpoch"] = now
                source_state["lastHookAt"] = hub.now_str()
            else:
                source_state["lastFallbackEpoch"] = now
                source_state["lastFallbackAt"] = hub.now_str()

    def mark_persisted(kind: str) -> None:
        now = int(time.time())
        with state_lock:
            if kind == "hook":
                source_state["lastHookPersistedEpoch"] = now
                source_state["lastHookPersistedAt"] = hub.now_str()
            else:
                source_state["lastFallbackPersistedEpoch"] = now
                source_state["lastFallbackPersistedAt"] = hub.now_str()
            source_state["lastSnapshotError"] = ""

    def mark_error(_kind: str, _generation: int, error: Exception) -> None:
        with state_lock:
            source_state["lastSnapshotError"] = str(error)
        hub.LOGGER.warning("device snapshot ingest failed: %s", error)

    def mark_success(kind: str, _generation: int, result: Dict[str, Any]) -> None:
        if result.get("accepted"):
            mark_persisted(kind)

    ingest_queue = DeviceSnapshotIngestQueue(
        history.ingest,
        hub.LOGGER,
        on_success=mark_success,
        on_error=mark_error,
    )
    hub.DEVICE_SNAPSHOT_INGEST_QUEUE = ingest_queue

    def relay_device_hook() -> Any:
        if not hub.check_hook_token():
            return jsonify({"ok": False, "error": "bad hook token"}), 401
        payload = request.get_json(silent=True)
        if payload is None:
            raw = request.get_data(as_text=True)
            try:
                payload = json.loads(raw)
            except (TypeError, ValueError):
                return jsonify({"ok": False, "error": "invalid device payload"}), 400
        try:
            generation = ingest_queue.submit("hook", payload)
            mark_source("hook")
            return jsonify({
                "ok": True,
                "accepted": True,
                "received": True,
                "persisted": False,
                "queued": True,
                "generation": generation,
                "authority": "labrelay_hook",
                "time": hub.now_str(),
            })
        except Exception as exc:
            history.logger.warning("Relay device hook rejected: %s", exc)
            return jsonify({"ok": False, "error": str(exc), "time": hub.now_str()}), 400

    def fallback_snapshot() -> Any:
        if not hub.check_hook_token():
            return jsonify({"ok": False, "error": "bad agent token"}), 401
        payload = request.get_json(silent=True)
        if payload is None:
            return jsonify({"ok": False, "error": "empty snapshot"}), 400
        now = int(time.time())
        with state_lock:
            persisted_epoch = int(source_state.get("lastHookPersistedEpoch") or 0)
            hook_age = now - persisted_epoch if persisted_epoch else 0
            hook_recent = bool(persisted_epoch) and hook_age <= HOOK_FALLBACK_GRACE_SECONDS
        if hook_recent:
            return jsonify({
                "ok": True,
                "accepted": False,
                "duplicateSource": True,
                "authority": "labrelay_hook",
                "hookAgeSeconds": max(0, hook_age),
                "time": hub.now_str(),
            })
        try:
            generation = ingest_queue.submit("fallback", payload)
            mark_source("fallback")
            return jsonify({
                "ok": True,
                "accepted": True,
                "received": True,
                "persisted": False,
                "queued": True,
                "generation": generation,
                "authority": "labrelay_snapshot_fallback",
                "time": hub.now_str(),
            })
        except Exception as exc:
            history.logger.warning("fallback device snapshot rejected: %s", exc)
            return jsonify({"ok": False, "error": str(exc), "time": hub.now_str()}), 400

    def sync_status() -> Any:
        if not hub.check_read_token():
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        health = hub.load_json(history.health_path, {})
        now = int(time.time())
        with state_lock:
            source = dict(source_state)
        hook_epoch = int(source.get("lastHookEpoch") or 0)
        hook_persisted_epoch = int(source.get("lastHookPersistedEpoch") or 0)
        hook_age = max(0, now - hook_epoch) if hook_epoch else 0
        hook_persisted_age = max(0, now - hook_persisted_epoch) if hook_persisted_epoch else 0
        return jsonify({
            "ok": True,
            **(health if isinstance(health, dict) else {}),
            **source,
            "authority": "labrelay_hook",
            "hookHealthy": bool(hook_persisted_epoch and hook_persisted_age <= HOOK_FALLBACK_GRACE_SECONDS),
            "hookAgeSeconds": hook_age,
            "hookPersistedAgeSeconds": hook_persisted_age,
            "fallbackAfterSeconds": HOOK_FALLBACK_GRACE_SECONDS,
            "liveRouterPollPersistence": False,
            "routerWebSocketIndependent": True,
            "ingestQueue": ingest_queue.status(),
        })

    hub.app.view_functions["hook_ruijie_devices"] = relay_device_hook
    hub.app.view_functions["api_router_devices_snapshot"] = fallback_snapshot
    hub.app.view_functions["api_router_devices_snapshot_status"] = sync_status
    hub.DEVICE_SYNC_SOURCE_STATE = source_state
    hub.HUB0935_DEVICE_SYNC_FIXED = True
    hub.LOGGER.info(
        "Hub device authority enabled: Relay hook durable, router live poll memory-only"
    )
