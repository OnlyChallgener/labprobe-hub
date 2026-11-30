import json
import logging
import threading
import time
from types import SimpleNamespace

from flask import Flask

from hub0935_sync_fix import (
    DeviceSnapshotIngestQueue,
    _patch_live_history_to_memory_only,
    _run_router_connection_without_app_keepalive,
    install_hub0935_device_sync_fix,
)


class FakeSocket:
    def __init__(self):
        self.closed = False
        self.timeout = None
        self.frames = [json.dumps({"type": "fast", "data": {"up": 1}})]

    def settimeout(self, value):
        self.timeout = value

    def recv(self):
        return self.frames.pop(0)

    def close(self):
        self.closed = True


class FakeMonitor:
    def __init__(self):
        self._stop = threading.Event()
        self._lock = threading.RLock()
        self._last_fast_at = 0.0
        self.connected = []
        self.messages = []

    def _set_connected(self, connected, url="", error=""):
        self.connected.append((connected, url, error))

    def _dispatch_message(self, message):
        self.messages.append(message)
        self._last_fast_at = time.time()
        self._stop.set()


def test_router_native_ws_is_passive_and_sends_no_application_keepalive(monkeypatch):
    socket = FakeSocket()
    monkeypatch.setattr(
        "hub0935_sync_fix.websocket.create_connection",
        lambda *args, **kwargs: socket,
    )
    monitor = FakeMonitor()

    _run_router_connection_without_app_keepalive(
        monitor,
        "ws://192.168.5.1/ws?auth=test",
        "http://192.168.5.1",
        "sid=test",
        False,
        "192.168.5.1",
    )

    assert monitor.connected[0][0] is True
    assert monitor.messages == [{"type": "fast", "data": {"up": 1}}]
    assert socket.closed is True
    # FakeSocket deliberately has no send()/ping() method.  Reaching this line
    # proves the receiver did not emit the old {"action":"keepalive"} frame.


class FakeHistory:
    def __init__(self):
        self.calls = []

    def ingest(self, payload, **kwargs):
        self.calls.append((payload, kwargs))
        return {"accepted": True, "persisted": True}


class FakeHub(SimpleNamespace):
    def now_str(self):
        return "2026-08-02 21:00:00"


def test_live_router_poll_cannot_persist_or_overwrite_relay_history():
    history = FakeHistory()
    hub = FakeHub(DURABLE_DEVICE_HISTORY=history)
    _patch_live_history_to_memory_only(hub)

    live = history.ingest(
        {"list": []},
        prepared_online=[{"mac": "aa:bb:cc:dd:ee:ff"}],
        prepared_total=1,
    )
    assert live["accepted"] is True
    assert live["liveOnly"] is True
    assert live["persisted"] is False
    assert history.calls == []

    durable = history.ingest({"list": [{"mac": "aa:bb:cc:dd:ee:ff"}]})
    assert durable["persisted"] is True
    assert len(history.calls) == 1


def test_snapshot_queue_coalesces_to_latest_without_blocking_submitter():
    started = threading.Event()
    release = threading.Event()
    calls = []

    def ingest(payload):
        calls.append(payload["id"])
        started.set()
        release.wait(2)
        return {"accepted": True}

    queue = DeviceSnapshotIngestQueue(ingest, logging.getLogger("test"))
    try:
        queue.submit("hook", {"id": 1})
        assert started.wait(1)
        queue.submit("hook", {"id": 2})
        queue.submit("hook", {"id": 3})
        release.set()
        deadline = time.monotonic() + 2
        while queue.status()["processedGeneration"] < 3 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert calls == [1, 3]
        status = queue.status()
        assert status["pending"] is False
        assert status["processedGeneration"] == 3
        assert status["workerAlive"] is True
    finally:
        queue.close()


class BlockingHistory:
    def __init__(self):
        self.health_path = "device_snapshot_health.json"
        self.started = threading.Event()
        self.release = threading.Event()
        self.calls = []

    def ingest(self, payload, **kwargs):
        self.calls.append(payload["id"])
        self.started.set()
        self.release.wait(2)
        return {"accepted": True, "persisted": True}


class RoutingFakeHub(SimpleNamespace):
    def __init__(self, history):
        app = Flask(__name__)
        app.add_url_rule("/hook/ruijie/devices", endpoint="hook_ruijie_devices", view_func=lambda: None, methods=["POST"])
        app.add_url_rule("/api/router/devices/snapshot", endpoint="api_router_devices_snapshot", view_func=lambda: None, methods=["POST"])
        app.add_url_rule("/api/router/devices/snapshot/status", endpoint="api_router_devices_snapshot_status", view_func=lambda: None, methods=["GET"])
        super().__init__(app=app, DURABLE_DEVICE_HISTORY=history, LOGGER=logging.getLogger("test"))

    def check_hook_token(self):
        return True

    def check_read_token(self):
        return True

    def now_str(self):
        return "2026-11-30 10:00:00"

    def load_json(self, path, default):
        return default


def test_relay_hook_returns_before_persistence_and_coalesces_burst():
    history = BlockingHistory()
    hub = RoutingFakeHub(history)
    install_hub0935_device_sync_fix(hub)
    queue = hub.DEVICE_SNAPSHOT_INGEST_QUEUE
    client = hub.app.test_client()
    responses = []
    try:
        thread = threading.Thread(target=lambda: responses.append(client.post("/hook/ruijie/devices", json={"id": 1})))
        thread.start()
        thread.join(0.5)
        assert not thread.is_alive()
        assert history.started.wait(1)
        first = responses[0]
        assert first.status_code == 200
        assert first.get_json()["received"] is True
        assert first.get_json()["persisted"] is False
        assert first.get_json()["queued"] is True

        assert client.post("/hook/ruijie/devices", json={"id": 2}).status_code == 200
        assert client.post("/hook/ruijie/devices", json={"id": 3}).status_code == 200
        history.release.set()
        deadline = time.monotonic() + 2
        while queue.status()["processedGeneration"] < 3 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert history.calls == [1, 3]
        status = client.get("/api/router/devices/snapshot/status").get_json()
        assert status["ingestQueue"]["pending"] is False
        assert status["ingestQueue"]["processedGeneration"] == 3
        assert status["lastHookPersistedEpoch"] > 0
    finally:
        history.release.set()
        queue.close()
