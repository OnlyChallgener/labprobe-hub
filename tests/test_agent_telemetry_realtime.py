"""让 agent 的 dashboard 推送也能喂 App 的实时帧。

动机是实测出来的：BE50（EG 线固件 3.0B11P380）上 hub 的 eWeb WS 采样通道压根不存在，
`/api/router/realtime` 永远回 `connected:false / sampleEpochMs:0 / 等待路由器本地实时采样`，
App 就一直「等待首帧」。而 agent 每 2 秒推的 telemetry 里其实有这些数（BE50 上值多为 0，
但键是齐的；设备数 7 是对的）。

BE72 上 eWeb 那条更快也更全，所以 agent 这条必须让路 —— 下面第 3、4 条钉的就是这个。
"""

import json
import time

import pytest

from router_core.realtime.router_realtime import RouterRealtimeEngine
from router_core.service.router_service import RouterService


# 2026-09-27 从 58444 那台 hub 的 /api/router/dashboard 里抄下来的真实形状。
BE50_TELEMETRY = {
    "cpuPercent": 0.0,
    "memoryPercent": 0.0,
    "storagePercent": None,
    "temperatureC": 0.0,
    "temperature2gC": 0.0,
    "temperature5gC": 0.0,
    "uptimeSeconds": 0,
    "onlineDeviceCount": 7,
    "connections": {"cps": 0, "flowCount": 0, "ipv4": 0, "ipv4Half": 0, "ipv4Local": 0,
                    "ipv6": 0, "ipv6Half": 0, "ipv6Local": 0, "max": 0},
    "wan": {"dailyDownloadBytes": 0, "dailyUploadBytes": 0, "downloadBps": 0,
            "totalDownloadBytes": 0, "totalUploadBytes": 0, "uploadBps": 0},
}


def _collect(engine):
    frames = []
    engine.subscribe(lambda raw: frames.append(json.loads(raw)))
    return frames


def test_flatten_maps_nested_agent_fields():
    sample = RouterRealtimeEngine.flatten_agent_telemetry({
        "cpuPercent": 6.02, "memoryPercent": 37.85, "storagePercent": 23.0,
        "uptimeSeconds": 1302851, "temperatureC": 72.0, "onlineDeviceCount": 7,
        "connections": {"ipv4": 128, "ipv6": 2, "ipv4Half": 20, "ipv6Half": 0, "cps": 3},
        "wan": {"downloadBps": 1074743, "uploadBps": 12000,
                "totalDownloadBytes": 999, "totalUploadBytes": 888},
    })
    assert sample["cpuPercent"] == 6.02
    assert sample["ipv4Connections"] == 128
    assert sample["ipv6Connections"] == 2
    assert sample["cps"] == 3
    assert sample["downloadBps"] == 1074743
    assert sample["uptimeSeconds"] == 1302851


def test_flatten_drops_unknown_instead_of_inventing_zero():
    # storagePercent: null 在 App 上是「--」；摊成 0.0 就成了「测到 0%」，是假数。
    sample = RouterRealtimeEngine.flatten_agent_telemetry(BE50_TELEMETRY)
    assert "storagePercent" not in sample
    assert sample["onlineDeviceCount"] == 7
    assert sample["ipv4Connections"] == 0


def test_device_snapshot_is_available_for_http_cold_start():
    engine = RouterRealtimeEngine()
    engine.accept_devices_snapshot({
        "sampleEpochMs": 1_000,
        "fullSnapshot": True,
        "devices": [{"mac": "aa:bb:cc:dd:ee:ff", "online": True, "uploadBps": 100}],
    })

    payload = engine.devices_payload()

    assert payload["sampleEpochMs"] == 1_000
    assert payload["devices"][0]["uploadBps"] == 100


def test_agent_telemetry_produces_the_first_router_frame_when_eweb_is_absent():
    engine = RouterRealtimeEngine()
    frames = _collect(engine)
    engine.accept_agent_telemetry(BE50_TELEMETRY, int(time.time() * 1000))
    router = [f for f in frames if f.get("type") == "router"]
    assert len(router) == 1
    data = router[0]["data"]
    assert data["connected"] is True
    assert data["ok"] is True
    assert data["stale"] is False
    assert data["source"] == "agent_dashboard_push"
    assert data["onlineDeviceCount"] == 7
    assert data["sampleEpochMs"] > 0


def test_agent_telemetry_supplements_missing_fields_without_overriding_fresh_eweb():
    engine = RouterRealtimeEngine()
    engine.accept_router_fast({"cpuPercent": 5.0, "downloadBps": 100}, int(time.time() * 1000))
    frames = _collect(engine)
    engine.accept_agent_telemetry({"cpuPercent": 99.0, "onlineDeviceCount": 7}, int(time.time() * 1000))
    router = [f for f in frames if f.get("type") == "router"]
    assert len(router) == 1
    data = router[0]["data"]
    assert data["source"] == "router_eweb_ws_fast"
    assert data["cpuPercent"] == 5.0
    assert data["downloadBps"] == 100
    assert data["onlineDeviceCount"] == 7


def test_agent_telemetry_takes_over_once_eweb_goes_quiet():
    engine = RouterRealtimeEngine()
    stale_ms = int(time.time() * 1000) - (engine.AGENT_TELEMETRY_TAKEOVER_SECONDS * 1000 + 5000)
    engine.accept_router_fast({"cpuPercent": 5.0}, stale_ms)
    frames = _collect(engine)
    engine.accept_agent_telemetry({"cpuPercent": 12.5, "onlineDeviceCount": 7}, int(time.time() * 1000))
    router = [f for f in frames if f.get("type") == "router"]
    assert len(router) == 1
    assert router[0]["data"]["source"] == "agent_dashboard_push"
    assert router[0]["data"]["cpuPercent"] == 12.5


def test_agent_connections_refresh_without_overriding_fast_rates():
    engine = RouterRealtimeEngine()
    now_ms = int(time.time() * 1000)
    engine.accept_router_fast({"downloadBps": 100}, now_ms)
    engine.accept_agent_telemetry({"connections": {"ipv4": 10, "ipv6": 1}}, now_ms)
    first = engine.router_payload()
    assert first["source"] == "router_eweb_ws_fast"
    assert first["downloadBps"] == 100
    assert first["ipv4Connections"] == 10
    assert first["connectionsEpochMs"] == now_ms

    engine.accept_agent_telemetry({"connections": {"ipv4": 11, "ipv6": 2}}, now_ms + 1000)
    second = engine.router_payload()
    assert second["downloadBps"] == 100
    assert second["ipv4Connections"] == 11
    assert second["ipv6Connections"] == 2
    assert second["connectionsEpochMs"] == now_ms + 1000


def test_slow_sample_does_not_refresh_fast_epoch_or_block_agent_takeover():
    engine = RouterRealtimeEngine()
    now_ms = int(time.time() * 1000)
    stale_fast_ms = now_ms - (engine.AGENT_TELEMETRY_TAKEOVER_SECONDS * 1000 + 5000)
    engine.accept_router_fast({"cpuPercent": 5.0, "downloadBps": 100}, stale_fast_ms)
    engine.accept_router_slow({"cpuPercent": 6.0, "storagePercent": 20.0}, now_ms)
    slow = engine.router_payload()
    assert slow["source"] == "router_eweb_ws_fast"
    assert slow["sampleEpochMs"] == stale_fast_ms
    assert slow["slowEpochMs"] == now_ms
    assert slow["stale"] is True

    frames = _collect(engine)
    engine.accept_agent_telemetry(BE50_TELEMETRY, now_ms)
    router = [frame for frame in frames if frame.get("type") == "router"]
    assert len(router) == 1
    assert router[0]["data"]["source"] == "agent_dashboard_push"
    assert router[0]["data"]["ipv4Connections"] == 0
    assert router[0]["data"]["ipv6Connections"] == 0


def test_agent_telemetry_ignores_payloads_without_any_contract_field():
    engine = RouterRealtimeEngine()
    frames = _collect(engine)
    engine.accept_agent_telemetry({"wireguard": {"peers": 2}}, int(time.time() * 1000))
    engine.accept_agent_telemetry(None)
    assert frames == []


@pytest.mark.parametrize("age_ms, stale", [(9000, False), (10000, False), (10001, True), (45000, True)])
def test_be50_agent_freshness_uses_sample_epoch_and_ten_second_window(monkeypatch, age_ms, stale):
    monkeypatch.setenv("PRIMARY_ROUTER_NAME", "BE50")
    monkeypatch.delenv("ROUTER_FIRMWARE_FAMILY", raising=False)
    monkeypatch.setattr("router_core.realtime.router_realtime.time.time", lambda: 1000.0)
    epoch_ms = 1_000_000 - age_ms
    engine = RouterRealtimeEngine()
    engine.accept_agent_telemetry({"cpuPercent": 7.0, "onlineDeviceCount": 7}, epoch_ms)

    sample = engine.get_router_calibration_snapshot()

    assert sample["sampleEpochMs"] == epoch_ms
    assert sample["sampleAgeMs"] == age_ms
    assert sample["stale"] is stale


@pytest.mark.parametrize("firmware, source", [("BE72", "agent"), ("BE50", "eweb")])
def test_other_router_sources_keep_three_second_freshness(monkeypatch, firmware, source):
    monkeypatch.setenv("PRIMARY_ROUTER_NAME", firmware)
    monkeypatch.delenv("ROUTER_FIRMWARE_FAMILY", raising=False)
    monkeypatch.setattr("router_core.realtime.router_realtime.time.time", lambda: 1000.0)
    engine = RouterRealtimeEngine()
    accept = engine.accept_agent_telemetry if source == "agent" else engine.accept_router_fast
    accept({"cpuPercent": 7.0}, 997_000)
    assert engine.get_router_calibration_snapshot()["stale"] is False
    accept({"cpuPercent": 7.0}, 996_999)
    snapshot = engine.get_router_calibration_snapshot()
    assert snapshot["sampleEpochMs"] == 997_000
    assert snapshot["stale"] is False


def test_older_agent_epoch_cannot_overwrite_newer_wan_rows():
    engine = RouterRealtimeEngine()
    frames = _collect(engine)
    engine.accept_agent_telemetry({
        "cpuPercent": 10.0,
        "wans": [{"wanId": "wan", "uploadBps": 10}, {"wanId": "wan1", "uploadBps": 20}],
    }, 2_000_000)
    frames.clear()
    engine.accept_agent_telemetry({
        "cpuPercent": 99.0,
        "wans": [{"wanId": "wan", "uploadBps": 99}],
    }, 1_000_000)
    assert frames == []
    snapshot = engine.get_router_calibration_snapshot()
    assert snapshot["sampleEpochMs"] == 2_000_000
    assert snapshot["cpuPercent"] == 10.0
    assert len(snapshot["wans"]) == 2


def test_agent_telemetry_flatten_preserves_per_wan_rows():
    sample = RouterRealtimeEngine.flatten_agent_telemetry({
        "wans": [{"wanId": "wan", "uploadBps": 10}, {"wanId": "wan1", "uploadBps": 20}],
        "wan": {"uploadBps": 30},
    })
    assert sample["wans"] == [
        {"wanId": "wan", "uploadBps": 10},
        {"wanId": "wan1", "uploadBps": 20},
    ]
    assert sample["uploadBps"] == 30


def test_realtime_wans_are_replaced_atomically_not_merged_or_summed():
    engine = RouterRealtimeEngine()
    engine.accept_router_fast({"wans": [
        {"wanId": "wan", "uploadBps": 10},
        {"wanId": "wan1", "uploadBps": 20},
    ]}, 1_000_000)
    engine.accept_router_fast({"wans": [{"wanId": "wan", "uploadBps": 30}]}, 2_000_000)
    frame = engine.router_payload()
    assert frame["wans"] == [{"wanId": "wan", "uploadBps": 30, "trafficObservedAt": 2000}]


def test_slow_sample_without_wans_preserves_current_rows():
    engine = RouterRealtimeEngine()
    engine.accept_router_fast({"wans": [{"wanId": "wan", "uploadBps": 10}]}, 1_000_000)
    engine.accept_router_slow({"storagePercent": 12.5}, 2_000_000)
    assert engine.router_payload()["wans"][0]["uploadBps"] == 10


def test_agent_sample_without_wans_does_not_keep_stale_eweb_rows():
    engine = RouterRealtimeEngine()
    engine.accept_router_fast({"wans": [{"wanId": "wan", "uploadBps": 10}]}, 1_000_000)
    engine.accept_agent_telemetry({"cpuPercent": 7.0}, 2_000_000)
    assert "wans" not in engine.router_payload()


@pytest.mark.parametrize("age_ms, connected", [(9000, True), (10001, False)])
def test_be50_status_confirms_only_agent_samples_within_freshness_window(monkeypatch, age_ms, connected):
    monkeypatch.setenv("PRIMARY_ROUTER_NAME", "BE50")
    monkeypatch.delenv("ROUTER_FIRMWARE_FAMILY", raising=False)
    monkeypatch.setattr("router_core.realtime.router_realtime.time.time", lambda: 1000.0)

    class Driver:
        def get_status(self):
            return {"connected": False, "sessionConnected": False, "dataAvailable": False}

    engine = RouterRealtimeEngine()
    engine.accept_agent_telemetry({"cpuPercent": 7.0}, 1_000_000 - age_ms)
    status = RouterService(Driver(), realtime=engine).get_status()

    assert status["connected"] is connected
    assert status["dataAvailable"] is connected
    assert status["sessionConnected"] is False
