import inspect
import json
from pathlib import Path
import threading
import time
from types import SimpleNamespace

from flask import Flask

import router_lite_realtime_patch as realtime_patch
from router_core.realtime.router_realtime import RouterRealtimeEngine
from router_device_live_sync_patch import RouterDeviceLiveSync
from router_lite_realtime_patch import RouterLiteRealtimeService, install_router_lite_realtime_patch
from router_ws_patch import RouterWebSocketMonitor, normalize_fast_message


def _fixture():
    app = Flask(__name__)
    publisher = SimpleNamespace(
        router=[],
        devices=[],
        publish_router_realtime=lambda payload: publisher.router.append(payload),
        publish_devices_realtime=lambda payload: publisher.devices.append(payload),
    )
    hub = SimpleNamespace(
        app=app,
        LOGGER=SimpleNamespace(info=lambda *_args: None, warning=lambda *_args: None),
        realtime_publisher=publisher,
        check_app_token=lambda: True,
        check_hook_token=lambda: True,
        norm_mac=lambda value: str(value or "").strip().lower().replace("-", ":"),
    )
    service = RouterLiteRealtimeService(hub)
    service.set_app_realtime_publisher(publisher)
    return hub, service


def _activate_both(service):
    service.set_wss_demand("app-test", True)


def test_router_http_reads_memory_without_starting_realtime_demand():
    _hub, service = _fixture()
    started = time.monotonic()
    payload = service.router_payload()
    elapsed = time.monotonic() - started

    assert elapsed < 0.05
    assert payload["ok"] is True
    assert payload["stale"] is True
    assert payload["source"] == "waiting_router_eweb_ws_fast"
    demand = service.demand_payload()
    assert demand["routerActive"] is False
    assert demand["devicesActive"] is False


def test_app_socket_wakes_relay_long_poll_but_does_not_request_router_samples():
    _hub, service = _fixture()
    entered = threading.Event()
    result = {}

    def wait_for_demand():
        entered.set()
        result.update(service.demand_payload(since=0, wait_seconds=2))

    thread = threading.Thread(target=wait_for_demand)
    thread.start()
    assert entered.wait(timeout=0.5)
    time.sleep(0.05)
    service.set_wss_demand("app-test", True)
    thread.join(timeout=0.8)

    assert not thread.is_alive()
    assert result["devicesActive"] is False
    assert result["sequence"] >= 1


def test_app_demand_lease_expires_and_relay_push_is_not_cached():
    _hub, service = _fixture()
    _activate_both(service)
    first_ms = int(time.time() * 1000)
    accepted = service.accept_push({
        "sampleEpochMs": first_ms,
        "routerSample": {"uploadBps": 1},
        "devices": [{"mac": "aa", "uploadBps": 2, "downloadBps": 3, "connectionCount": 4}],
    })
    assert accepted["acceptedRouter"] is False
    assert accepted["acceptedDevices"] is False

    service.set_wss_demand("app-test", False)

    expired = service.accept_push({
        "sampleEpochMs": first_ms + 1000,
        "routerSample": {"uploadBps": 999},
        "devices": [{"mac": "aa", "uploadBps": 888, "downloadBps": 777, "connectionCount": 6}],
    })
    assert expired["routerActive"] is False
    assert expired["devicesActive"] is False
    assert expired["acceptedRouter"] is False
    assert expired["acceptedDevices"] is False

    # Inspect memory directly so the assertion itself does not renew APP demand.
    with service._lock:
        assert service._router_sample == {}
        assert service._router_epoch_ms == 0
        assert service._devices == []
        assert service._devices_epoch_ms == 0


def test_relay_device_sample_does_not_enter_router_core_realtime_engine():
    hub, _legacy_service = _fixture()
    engine = RouterRealtimeEngine()
    frames = []
    engine.subscribe(lambda raw: frames.append(json.loads(raw)))
    service = RouterLiteRealtimeService(hub, router_realtime=engine)
    service.set_wss_demand("app-core", True)
    epoch_ms = int(time.time() * 1000)

    service.accept_push({
        "sampleEpochMs": epoch_ms,
        "source": "relay_local_dev_sta",
        "devices": [{"mac": "AA-BB", "uploadBps": 12, "downloadBps": 34, "connectionCount": 5}],
    })

    assert frames == []
    snapshot = engine.devices_payload()
    assert snapshot["devices"] == []
    assert snapshot["sampleEpochMs"] == 0


def test_ws_fast_updates_router_memory_sample_and_pushes_native_wss():
    hub, service = _fixture()
    now_ms = int(time.time() * 1000)
    service.accept_router_fast({
        "uploadBps": "1234",
        "downloadBps": 5678,
        "ipv4Connections": "9",
        "ipv6Connections": 10,
        "cpuPercent": "11.5",
    }, now_ms)

    router = service.router_payload()
    assert router["uploadBps"] == 1234
    assert router["downloadBps"] == 5678
    assert router["ipv4Connections"] == 9
    assert router["source"] == "router_eweb_ws_fast"
    assert router["sampleAgeMs"] < 500
    assert router["stale"] is False
    assert hub.realtime_publisher.router[-1]["uploadBps"] == 1234


def test_relay_push_is_acknowledged_without_becoming_a_data_source():
    hub, service = _fixture()
    _activate_both(service)
    now_ms = int(time.time() * 1000)
    response = service.accept_push({
        "source": "relay_local_dev_sta",
        "agentVersion": "0.2.11",
        "sampleEpochMs": now_ms,
        "routerSample": {
            "uploadBps": "1234",
            "downloadBps": 5678,
            "ipv4Connections": "9",
            "ipv6Connections": 10,
            "cpuPercent": "11.5",
        },
        "devices": [{
            "mac": "AA-BB-CC-DD-EE-FF",
            "uploadBps": "101",
            "downloadBps": 202,
            "connectionCount": "3",
            "name": "must not be stored",
        }],
    })

    assert response["ok"] is True
    assert response["acceptedRouter"] is False
    assert response["acceptedDevices"] is False
    router = service.router_payload()
    devices = service.devices_payload()
    assert "uploadBps" not in router
    assert router["source"] == "waiting_router_eweb_ws_fast"
    assert devices["devices"] == []
    assert devices["stale"] is True
    assert hub.realtime_publisher.router == []
    assert hub.realtime_publisher.devices == []


def test_agent_telemetry_push_becomes_a_router_frame_when_eweb_is_absent():
    hub, _service = _fixture()
    engine = RouterRealtimeEngine()
    frames = []
    engine.subscribe(lambda raw: frames.append(json.loads(raw)))
    service = RouterLiteRealtimeService(hub, router_realtime=engine)
    service.set_wss_demand("app-core", True)
    epoch_ms = int(time.time() * 1000)

    response = service.accept_push({
        "router": "BE50",
        "source": "relay_local_dev_sta",
        "agentVersion": "0.2.70",
        "sampleEpochMs": epoch_ms,
        "telemetry": {
            "cpuPercent": 6.02,
            "memoryPercent": 37.85,
            "storagePercent": None,
            "uptimeSeconds": 1302851,
            "temperatureC": 72.0,
            "onlineDeviceCount": 7,
            "connections": {"ipv4": 128, "ipv6": 2, "ipv4Half": 20, "cps": 3},
            "wan": {"downloadBps": 1074743, "uploadBps": 12000, "totalDownloadBytes": 999},
        },
        "devices": [],
    })

    assert response["ok"] is True
    # 终端那一路照旧只应答不落缓存，这条只开路由器实时。
    assert response["acceptedRouter"] is False
    assert response["acceptedDevices"] is False
    assert service.devices_payload()["devices"] == []

    data = frames[-1]["data"]
    assert frames[-1]["type"] == "router"
    assert data["source"] == "agent_dashboard_push"
    assert data["sampleEpochMs"] == epoch_ms
    assert data["downloadBps"] == 1074743
    assert data["ipv4Connections"] == 128
    assert data["onlineDeviceCount"] == 7
    assert "storagePercent" not in data

    payload = service.router_payload()
    assert payload["connected"] is True
    assert payload["stale"] is False
    assert payload["cpuPercent"] == 6.02
    assert hub.realtime_publisher.router == []


def test_agent_telemetry_push_yields_to_a_fresh_eweb_sample():
    hub, _service = _fixture()
    engine = RouterRealtimeEngine()
    frames = []
    engine.subscribe(lambda raw: frames.append(json.loads(raw)))
    service = RouterLiteRealtimeService(hub, router_realtime=engine)
    service.set_wss_demand("app-core", True)
    now_ms = int(time.time() * 1000)
    engine.accept_router_fast({"uploadBps": 1, "downloadBps": 2}, now_ms)

    service.accept_push({
        "sampleEpochMs": now_ms + 10,
        "telemetry": {"cpuPercent": 99.0, "wan": {"downloadBps": 9}},
    })

    assert frames[-1]["data"]["source"] == "router_eweb_ws_fast"
    assert service.router_payload()["downloadBps"] == 2
    # 让路就是整帧不要，不是把 agent 的数混进 eWeb 帧里。
    assert "cpuPercent" not in service.router_payload()


def test_agent_telemetry_push_takes_over_once_eweb_goes_quiet():
    hub, _service = _fixture()
    engine = RouterRealtimeEngine()
    frames = []
    engine.subscribe(lambda raw: frames.append(json.loads(raw)))
    service = RouterLiteRealtimeService(hub, router_realtime=engine)
    service.set_wss_demand("app-core", True)
    now_ms = int(time.time() * 1000)
    quiet_ms = now_ms - int(engine.AGENT_TELEMETRY_TAKEOVER_SECONDS * 1000) - 1000
    engine.accept_router_fast({"uploadBps": 1, "downloadBps": 2}, quiet_ms)

    service.accept_push({
        "sampleEpochMs": now_ms,
        "telemetry": {"cpuPercent": 12.5, "wan": {"downloadBps": 9}},
    })

    payload = service.router_payload()
    assert frames[-1]["data"]["source"] == "agent_dashboard_push"
    assert payload["downloadBps"] == 9
    assert payload["cpuPercent"] == 12.5
    assert payload["stale"] is False


def test_router_core_owns_router_and_device_samples_independently():
    _hub, _service = _fixture()
    engine = RouterRealtimeEngine()
    first_ms = int(time.time() * 1000)
    engine.accept_router_fast({
        "uploadBps": 1,
        "downloadBps": 2,
    }, first_ms)
    engine.accept_devices_snapshot({
        "sampleEpochMs": first_ms,
        "delta": False,
        "devices": [{"mac": "aa", "uploadBps": 3, "downloadBps": 4, "connectionCount": 5}],
    })
    engine.accept_router_fast({
        "uploadBps": 9,
        "downloadBps": 8,
    }, first_ms + 10)

    assert engine.router_payload()["uploadBps"] == 9
    assert engine.devices_payload()["devices"][0]["uploadBps"] == 3


def test_relay_device_push_never_publishes_wss_rows():
    hub, service = _fixture()
    _activate_both(service)
    first_ms = int(time.time() * 1000)
    service.accept_push({
        "sampleEpochMs": first_ms,
        "devices": [
            {"mac": "aa", "uploadBps": 1, "downloadBps": 2, "connectionCount": 3},
            {"mac": "bb", "uploadBps": 4, "downloadBps": 5, "connectionCount": 6},
        ],
    })
    service.accept_push({
        "sampleEpochMs": first_ms + 2000,
        "devices": [
            {"mac": "aa", "uploadBps": 1, "downloadBps": 2, "connectionCount": 3},
            {"mac": "bb", "uploadBps": 40, "downloadBps": 5, "connectionCount": 6},
        ],
    })

    assert hub.realtime_publisher.devices == []


def test_expired_samples_are_reported_stale_without_blocking():
    _hub, service = _fixture()
    _activate_both(service)
    stale_after_seconds = max(
        realtime_patch.ROUTER_STALE_MS,
        realtime_patch.DEVICES_STALE_MS,
    ) / 1000.0 + 1.0
    old_ms = int((time.time() - stale_after_seconds) * 1000)
    service.accept_router_fast({
        "uploadBps": 1,
    }, old_ms)
    service.accept_push({
        "sampleEpochMs": old_ms,
        "devices": [],
    })

    assert service.router_payload()["stale"] is True
    assert service.devices_payload()["stale"] is True


def test_install_registers_app_and_agent_routes():
    hub, _service = _fixture()
    installed = install_router_lite_realtime_patch(hub, SimpleNamespace())
    rules = {rule.rule for rule in hub.app.url_map.iter_rules()}

    assert "/api/router/realtime" in rules
    assert "/api/devices/realtime" in rules
    assert "/api/router/realtime/agent/demand" in rules
    assert "/api/router/realtime/agent/push" in rules
    installed.stop()


def test_service_contains_no_high_frequency_eweb_or_full_sync_path():
    source = inspect.getsource(__import__("router_lite_realtime_patch"))
    assert "requests.Session" not in source
    assert "ws_sysinfo" not in source
    assert "user_list" not in source
    assert "sync_devices" not in source
    assert "_rpc_lock" not in source
    assert "relay_local_dev_sta" in source
    assert "router_eweb_ws_fast" in source
    assert "MQTT_PUBLISHER" not in source
    assert 'demand["acceptedRouter"]' in source
    assert 'demand["acceptedDevices"]' in source


def test_ws_fast_normalizer_extracts_realtime_numbers_without_history():
    sample = normalize_fast_message({
        "type": "fast",
        "data": {
            "cpu_usage": 12,
            "memutil": "34.5%",
            "temp": 48,
            "runtime": 3600,
            "wan_stat": {"wans": {
                "up": "111",
                "down": 222,
                "total_up": 333,
                "total_down": 444,
                "ipv4_connection_count": 7,
                "ipv6_connection_count": 8,
                "ipv4_half_connection_count": 1,
                "ipv6_half_connection_count": 2,
                "cps": 3,
            }},
        },
    })

    assert sample["uploadBps"] == 111
    assert sample["downloadBps"] == 222
    assert sample["ipv4Connections"] == 7
    assert sample["ipv6Connections"] == 8
    assert sample["cpuPercent"] == 12.0
    assert sample["memoryPercent"] == 34.5
    assert sample["temperatureC"] == 48.0
    assert sample["uptimeSeconds"] == 3600


def test_ws_fast_dispatch_does_not_touch_http_dashboard_or_device_sync():
    calls = []

    class ForbiddenClient:
        def login(self, *_args, **_kwargs):
            raise AssertionError("login must not be called from fast dispatch")

        def dashboard(self, *_args, **_kwargs):
            raise AssertionError("dashboard must not be called from fast dispatch")

        def devices(self, *_args, **_kwargs):
            raise AssertionError("devices must not be called from fast dispatch")

    logger = SimpleNamespace(
        info=lambda *_args: None,
        warning=lambda *_args: None,
        debug=lambda *_args, **_kwargs: None,
    )
    monitor = RouterWebSocketMonitor(ForbiddenClient(), logger)
    monitor.set_fast_handler(lambda sample, epoch_ms: calls.append((sample, epoch_ms)))
    monitor._dispatch_message({
        "type": "fast",
        "data": {"wan_stat": {"wans": {"up": 5, "down": 6}}, "cpu_usage": 7},
    })

    assert len(calls) == 1
    assert calls[0][0]["uploadBps"] == 5
    assert calls[0][0]["downloadBps"] == 6
    assert calls[0][0]["cpuPercent"] == 7.0


def test_full_device_snapshot_publishes_raw_rate_without_hub_smoothing():
    hub = SimpleNamespace(
        LOGGER=SimpleNamespace(info=lambda *_args: None, warning=lambda *_args: None),
        norm_mac=lambda value: str(value or "").strip().lower().replace("-", ":"),
        parse_ruijie_devices=lambda payload: ([
            {
                "mac": item["mac"], "online": True, "presenceState": "online",
                "uploadBps": item["raw"]["uploadBps"],
                "downloadBps": item["raw"]["downloadBps"],
                "connectionCount": item["raw"]["connectionCount"],
            }
            for item in payload["list"]
        ], payload.get("total", len(payload["list"]))),
        load_device_archive=lambda: {},
        STATE_FILE="state.json",
        load_json=lambda path, default: dict(default),
        now_str=lambda: "2026-11-24 12:00:00",
        hydrate_device_with_archive=lambda device, archive, state=None: dict(device),
        attach_hub_local_ipv6_to_nas_devices=lambda rows, **kwargs: rows,
        human_duration=lambda seconds: f"{seconds}s",
    )
    sync = RouterDeviceLiveSync(hub, client=None, start=False)
    sync.latest = {
        "sampleEpochMs": 1,
        "devices": [{"mac": "aa", "uploadBps": 8000, "downloadBps": 16000}],
    }

    rows, total = sync._hydrate({
        "list": [{"mac": "aa", "raw": {"uploadBps": 800, "flowUp": 999, "downloadBps": 1200, "flowDown": 9999, "connectionCount": 3, "flow_cnt": 9}}],
        "total": 1,
    })

    assert total == 1
    assert rows[0]["uploadBps"] == 800
    assert rows[0]["downloadBps"] == 1200
    assert rows[0]["connectionCount"] == 3


def test_full_device_snapshot_omits_unknown_rates_instead_of_zero():
    hub = SimpleNamespace(
        LOGGER=SimpleNamespace(info=lambda *_args: None, warning=lambda *_args: None),
        norm_mac=lambda value: str(value or "").strip().lower().replace("-", ":"),
        parse_ruijie_devices=lambda payload: (payload["list"], payload.get("total", len(payload["list"]))),
        load_device_archive=lambda: {},
        STATE_FILE="state.json",
        load_json=lambda path, default: dict(default),
        now_str=lambda: "2026-11-24 12:00:00",
        hydrate_device_with_archive=lambda device, archive, state=None: dict(device),
        attach_hub_local_ipv6_to_nas_devices=lambda rows, **kwargs: rows,
        human_duration=lambda seconds: f"{seconds}s",
    )
    sync = RouterDeviceLiveSync(hub, client=None, start=False)
    sync.latest = {
        "sampleEpochMs": 1,
        "devices": [{"mac": "aa", "uploadBps": 8000, "downloadBps": 16000, "connectionCount": 9}],
    }

    rows, _ = sync._hydrate({"list": [{"mac": "aa", "raw": {}}], "total": 1})

    assert "uploadBps" not in rows[0]
    assert "downloadBps" not in rows[0]
    assert "connectionCount" not in rows[0]
