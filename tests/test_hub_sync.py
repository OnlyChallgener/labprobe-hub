import copy
import os
import tempfile
import time
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch
from zoneinfo import ZoneInfo


TEST_ROOT = tempfile.mkdtemp(prefix="labprobe-hub-test-")
os.environ["DATA_DIR"] = str(Path(TEST_ROOT) / "data")
os.environ["CONFIG_DIR"] = str(Path(TEST_ROOT) / "config")
os.environ["BACKUPS_DIR"] = str(Path(TEST_ROOT) / "backups")
os.environ["LOGS_DIR"] = str(Path(TEST_ROOT) / "logs")
os.environ["CONFIG_PATH"] = str(Path(TEST_ROOT) / "config" / "config.yaml")
os.environ["APP_TOKEN"] = "test-app-token"
os.environ["HOOK_TOKEN"] = "test-hook-token"
os.environ["HUB_ADVERTISE_URL"] = "http://192.168.1.20:58443"

import hub  # noqa: E402


def test_new_terminal_schema_separates_online_offline_and_unknown():
    payload = {
        "total": 3,
        "list": [
            {"mac": "02:00:00:00:00:01", "state": "online", "devModel": "Phone", "flowUp": "1600", "flowDown": "1424", "flow_cnt": "4"},
            {"mac": "02:00:00:00:00:02", "state": "offline", "devModel": "IoT", "offlinetime": "2026-11-30 10:00:00"},
            {"mac": "02:00:00:00:00:03", "state": "2", "devModel": "Watch"},
        ],
    }

    rows, total = hub.parse_ruijie_devices(payload)
    counts = hub.terminal_presence_counts(rows)

    assert total == 3
    assert counts == {"total": 3, "online": 1, "offline": 1, "unknown": 1}
    assert rows[0]["uploadBps"] == 1600
    assert rows[0]["downloadBps"] == 1424
    assert rows[0]["connectionCount"] == 4
    assert rows[1]["online"] is False
    assert rows[1]["offlineAt"] == "2026-11-30 10:00:00"
    assert rows[2]["presenceState"] == "unknown"


def test_legacy_terminal_rows_keep_online_list_semantics():
    rows, total = hub.parse_ruijie_devices({
        "total": 1,
        "list": [{"mac": "02:00:00:00:00:01", "userIp": "192.168.5.10"}],
    })

    assert total == 1
    assert rows[0]["online"] is True
    assert rows[0]["presenceState"] == "online"


def test_device_hook_throttles_large_archive_writes(monkeypatch):
    now = int(time.time())
    state = {"deviceArchiveUpdatedAt": now}
    archived = []
    monkeypatch.setattr(hub, "check_hook_token", lambda: True)
    monkeypatch.setattr(hub, "parse_ruijie_devices", lambda payload: ([{"mac": "02:00:00:00:00:01", "online": True}], 1))
    monkeypatch.setattr(hub, "update_daily_online_durations", lambda rows: rows)
    monkeypatch.setattr(hub, "parse_ipv6_neighbors", lambda payload: [])
    monkeypatch.setattr(hub, "merge_ipv6_neighbors_to_archive", lambda rows: 0, raising=False)
    monkeypatch.setattr(hub, "load_device_archive", lambda: {})
    monkeypatch.setattr(hub, "hydrate_device_with_archive", lambda device, archive, state=None: device)
    monkeypatch.setattr(hub, "attach_hub_local_ipv6_to_nas_devices", lambda rows: rows)
    monkeypatch.setattr(hub, "archive_device_snapshots", lambda rows: archived.append(rows))
    monkeypatch.setattr(hub, "build_watched_devices", lambda rows, **kwargs: [])
    monkeypatch.setattr(hub, "load_json", lambda path, default: state if path == hub.STATE_FILE else default)
    monkeypatch.setattr(hub, "save_json", lambda path, value: None)

    client = hub.app.test_client()
    assert client.post("/hook/ruijie/devices", json={}).status_code == 200
    assert archived == []

    state["deviceArchiveUpdatedAt"] = now - hub.DEVICE_ARCHIVE_WRITE_INTERVAL_SEC - 1
    assert client.post("/hook/ruijie/devices", json={}).status_code == 200
    assert len(archived) == 1


def test_archive_device_snapshots_saves_once(monkeypatch):
    archive = {}
    saves = []
    monkeypatch.setattr(hub, "load_device_archive", lambda: archive)
    monkeypatch.setattr(hub, "save_device_archive", lambda value: saves.append(value))

    hub.archive_device_snapshots([
        {"mac": "02:00:00:00:00:01", "name": "Phone", "ip": "192.168.1.2"},
        {"mac": "02:00:00:00:00:02", "name": "Laptop", "ip": "192.168.1.3"},
    ])

    assert len(saves) == 1
    assert set(saves[0]) == {"02:00:00:00:00:01", "02:00:00:00:00:02"}
    assert saves[0]["02:00:00:00:00:01"]["lastIp"] == "192.168.1.2"


def test_ipv6_ranking_scores_each_record_once(monkeypatch):
    calls = []
    original = hub.score_ipv6_record

    def score(record):
        calls.append(record.get("ip"))
        return original(record)

    monkeypatch.setattr(hub, "score_ipv6_record", score)
    records = [
        {"ip": "2001:4860:4860::8888", "state": "REACHABLE"},
        {"ip": "2001:4860:4860::8844", "state": "STALE"},
    ]
    ranked = hub.ranked_ipv6_records(records)
    assert len(ranked) == 2
    assert sorted(calls) == sorted(record["ip"] for record in records)


def test_ipv6_records_cap_unbounded_source_and_deduplicate():
    records = [
        {
            "ip": "2001:4860:4860::8888",
            "source": "router_ndp_" + "x" * 70_000,
            "state": "REACHABLE",
            "dev": "br-lan",
            "lastSeen": "2026-11-30 10:00:00",
        },
        {"ip": "2001:4860:4860::8888", "source": "duplicate", "state": "REACHABLE", "dev": "br-lan"},
        {"ip": "2001:4860:4860::8844", "source": "router_ndp_" + "y" * 70_000},
    ]

    normalized = hub.normalize_ipv6_records(records)

    assert len(normalized) == 2
    assert normalized[0]["source"] == "duplicate"
    assert len(normalized[1]["source"]) == 128
    assert normalized[0]["state"] == "REACHABLE"
    assert normalized[0]["dev"] == "br-lan"


def test_load_device_archive_compacts_legacy_ipv6_records_once(monkeypatch):
    archive = {
        "02:00:00:00:00:01": {
            "mac": "02:00:00:00:00:01",
            "ipv6Records": [{
                "ip": "2001:4860:4860::8888",
                "source": "router_ndp_" + "x" * 70_000,
                "state": "REACHABLE",
                "lastSeen": "2026-11-30 10:00:00",
            }],
        }
    }
    saves = []
    monkeypatch.setattr(hub, "load_json", lambda _path, _default: archive)
    monkeypatch.setattr(hub, "save_device_archive", lambda value: saves.append(value))

    loaded = hub.load_device_archive()

    assert len(saves) == 1
    assert len(loaded["02:00:00:00:00:01"]["ipv6Records"][0]["source"]) == 128
    hub.load_device_archive()
    assert len(saves) == 1


def test_router_push_coalesces_unchanged_state_and_neighbor_writes(monkeypatch):
    state = {"router": {"lanIpv6Prefixes": []}, "nas": {"exitIpv4": "203.0.113.1", "exitIpv6": "2001:db8::1"}}
    saves = []
    merges = []
    monkeypatch.setattr(hub, "check_push_token", lambda: True)
    monkeypatch.setattr(hub, "load_json", lambda path, default: copy.deepcopy(state))
    monkeypatch.setattr(hub, "save_json", lambda path, value: saves.append(copy.deepcopy(value)))
    monkeypatch.setattr(hub, "parse_ipv6_neighbors", lambda payload: [])
    monkeypatch.setattr(hub, "merge_ipv6_neighbors_to_archive", lambda rows, prefixes: merges.append((rows, prefixes)) or 0, raising=False)
    monkeypatch.setattr(hub, "ROUTER_PUSH_CACHE", {
        "state": {}, "stableUpdate": None, "savedAt": 0.0,
        "neighborKey": None, "neighborMergedAt": 0.0,
    })
    client = hub.app.test_client()
    payload = {"type": "snapshot", "router": "BE72", "lan_ip": "192.168.5.1"}

    assert client.post("/api/router/push", json=payload).status_code == 200
    assert len(saves) == 1
    assert len(merges) == 1
    assert client.post("/api/router/push", json=payload).status_code == 200
    assert len(saves) == 1
    assert len(merges) == 1

    changed = {**payload, "lan_ip": "192.168.5.2"}
    assert client.post("/api/router/push", json=changed).status_code == 200
    assert len(saves) == 2
    assert len(merges) == 1


def test_status_refresh_trigger_is_throttled_when_nas_exit_is_missing(monkeypatch):
    monkeypatch.setattr(hub, "LAST_STATUS_REFRESH_TRIGGER_AT", 0.0)
    monkeypatch.setattr(hub, "_refresh_status_cache_worker", lambda force=False: None)
    state = {"nas": {"exitIpv4": "203.0.113.1"}, "hub": {}}
    hub.trigger_status_refresh_if_needed(state, force=True)
    first = hub.LAST_STATUS_REFRESH_TRIGGER_AT
    assert first > 0
    hub.trigger_status_refresh_if_needed(state, force=True)
    assert hub.LAST_STATUS_REFRESH_TRIGGER_AT == first


class HubSyncApiTests(unittest.TestCase):
    def setUp(self):
        self.client = hub.app.test_client()
        self.headers = {"Authorization": "Bearer test-app-token"}
        self.command_path = hub.DATA_DIR / "test-portmap-commands.json"
        self.command_path.unlink(missing_ok=True)

    def _write_commands(self, commands):
        hub.save_json(self.command_path, {"commands": commands})

    def _read_commands(self):
        return hub.load_json(self.command_path, {"commands": []})["commands"]

    def test_snapshot_delta_and_revision(self):
        hub.save_json(hub.STATE_FILE, {"router": {"name": "Ruijie"}})
        hub.save_json(hub.DEVICES_FILE, {
            "updatedAt": "2026-07-17 10:00:00",
            "online": [{"mac": "02:00:00:00:00:01", "name": "Phone", "online": True}],
            "watched": [{"mac": "02:00:00:00:00:01", "name": "Phone", "online": True}],
        })
        hub.add_event({"type": "device_online", "name": "Phone", "mac": "02:00:00:00:00:01"})

        snapshot = self.client.get("/api/sync/snapshot", headers=self.headers)
        self.assertEqual(snapshot.status_code, 200)
        body = snapshot.get_json()
        revision = body["revision"]
        self.assertEqual(len(body["devices"]["online"]), 1)
        self.assertEqual(len(body["events"]), 1)

        hub.save_json(hub.DEVICES_FILE, {
            "updatedAt": "2026-07-17 10:01:00",
            "online": [],
            "watched": [{"mac": "02:00:00:00:00:01", "name": "Phone", "online": False}],
        })
        delta = self.client.get(f"/api/sync/changes?since={revision}", headers=self.headers)
        self.assertEqual(delta.status_code, 200)
        changes = delta.get_json()["changes"]
        self.assertTrue(any(x["entity"] == "online_device" and x["operation"] == "delete" for x in changes))
        self.assertTrue(any(x["entity"] == "device" and x["operation"] == "upsert" for x in changes))

    def test_snapshot_compacts_nested_event_device_payload(self):
        previous_events = hub.load_json(hub.EVENTS_FILE, [])
        self.addCleanup(lambda: hub.save_json(hub.EVENTS_FILE, previous_events))
        hub.save_json(hub.EVENTS_FILE, [{
            "id": 1,
            "type": "device_online",
            "title": "设备上线",
            "device": {"mac": "02:00:00:00:00:01", "name": "Phone", "raw": {"large": "x" * 1000}},
        }])
        response = self.client.get("/api/sync/snapshot", headers=self.headers)
        self.assertEqual(response.status_code, 200)
        event = response.get_json()["events"][0]
        self.assertEqual(event["device"]["name"], "Phone")
        self.assertNotIn("raw", event["device"])

    def test_certificate_expiry_event_is_synced_once_and_visible_in_events(self):
        previous_events = hub.load_json(hub.EVENTS_FILE, [])
        self.addCleanup(lambda: hub.save_json(hub.EVENTS_FILE, previous_events))
        hub.save_json(hub.EVENTS_FILE, [])
        payload = {
            "type": "certificate_expiry",
            "eventKey": "cert-1:2026-12-01:7",
            "title": "证书将在 7 天后到期",
            "name": "Hub HTTPS · hub.example.com",
            "newValue": "hub.example.com · 到期 2026-12-01",
            "domain": "hub.example.com",
            "expiresOn": "2026-12-01",
            "daysRemaining": 7,
        }

        created = self.client.post("/api/events", headers=self.headers, json=payload)
        duplicate = self.client.post("/api/events", headers=self.headers, json=payload)
        listed = self.client.get("/api/events", headers=self.headers)

        self.assertEqual(created.status_code, 201)
        self.assertFalse(created.get_json()["duplicate"])
        self.assertEqual(duplicate.status_code, 200)
        self.assertTrue(duplicate.get_json()["duplicate"])
        self.assertEqual(1, len(listed.get_json()["events"]))
        self.assertEqual("certificate_expiry", listed.get_json()["events"][0]["type"])
        self.assertEqual(self.client.post("/api/events", headers=self.headers, json={"type": "other"}).status_code, 400)
        self.assertEqual(self.client.post("/api/events", json=payload).status_code, 401)

    def test_portmap_list_exposes_document_revision_and_command_sync_state(self):
        rule = {"id": "map-1", "name": "Web", "enabled": True, "listenPort": 20000}
        hub.save_json(hub.PORTMAP_RULES_FILE, {"version": 1, "revision": 7, "updatedAt": "2026-08-10 10:00:00", "rules": [rule]})
        hub.save_json(hub.PORTMAP_COMMANDS_FILE, {"commands": [{
            "id": "cmd-1", "router": hub._portmap_router_name(), "action": "upsert",
            "payload": {"rule": rule}, "status": "pending",
        }]})
        response = self.client.get("/api/portmaps", headers=self.headers)
        body = response.get_json()
        self.assertEqual(response.status_code, 200)
        self.assertTrue(body["rulesLoaded"])
        self.assertEqual(body["rulesRevision"], 7)
        self.assertEqual(body["rulesUpdatedAt"], "2026-08-10 10:00:00")
        self.assertEqual(body["rules"][0]["syncState"], "syncing")

    def test_lucky_requests_bypass_global_data_lock(self):
        self.assertFalse(hub.request_uses_data_lock('/api/lucky/connections'))
        self.assertFalse(hub.request_uses_data_lock('/api/lucky/instance/certificates/cert/download'))

    def test_portmap_service_type_is_preserved_by_the_hub_model(self):
        payload = {
            "id": "map-service-type",
            "wanId": "WAN1",
            "name": "NAS HTTPS",
            "enabled": True,
            "mode": "6to4",
            "listenPort": 20000,
            "targetMode": "ipv4",
            "targetIpv4": "192.168.5.46",
            "targetIpv6": "",
            "targetIpv6Suffix": "",
            "targetMac": "",
            "targetPort": 443,
            "serviceType": "HTTPS",
            "expiresAt": None,
            "leaseSeconds": 0,
            "maxConnections": 32,
            "idleTimeoutSec": 300,
        }
        created = hub._clean_portmap_rule(payload)
        updated = hub._clean_portmap_rule({"name": "NAS Web"}, created)
        self.assertEqual(created["serviceType"], "HTTPS")
        self.assertEqual(created["wanId"], "wan1")
        self.assertEqual(updated["serviceType"], "HTTPS")
        self.assertEqual(updated["wanId"], "wan1")

    def test_portmap_legacy_rule_defaults_to_wan(self):
        cleaned = hub._clean_portmap_rule({
            "id": "map-legacy", "name": "Legacy", "enabled": True, "mode": "6to4",
            "listenPort": 20001, "targetMode": "ipv4", "targetIpv4": "192.168.5.46",
            "targetPort": 443,
        })
        self.assertEqual(cleaned["wanId"], "wan")

    def test_portmap_listen_port_accepts_full_valid_range(self):
        from labrelay_sync_patch import PORTMAP_PORT_MAX, PORTMAP_PORT_MIN, STUN_LOCAL_PORT_MAX, STUN_LOCAL_PORT_MIN
        self.assertEqual((PORTMAP_PORT_MIN, PORTMAP_PORT_MAX), (1, 65535))
        self.assertEqual((STUN_LOCAL_PORT_MIN, STUN_LOCAL_PORT_MAX), (30000, 32767))
        for port in (1, 3499, 65535):
            cleaned = hub._clean_portmap_rule({
                "id": f"map-port-{port}", "name": "Port range", "enabled": True, "mode": "6to6",
                "listenPort": port, "targetMode": "ipv6_full", "targetIpv6": "2001:db8::53",
                "targetPort": 443,
            })
            self.assertEqual(port, cleaned["listenPort"])
        for port in (0, 65536):
            with self.assertRaisesRegex(ValueError, "1-65535"):
                hub._clean_portmap_rule({
                    "id": f"map-invalid-{port}", "name": "Invalid", "enabled": True, "mode": "6to6",
                    "listenPort": port, "targetMode": "ipv6_full", "targetIpv6": "2001:db8::53",
                    "targetPort": 443,
                })

    def test_portmap_permanent_expiry_is_null_and_timezone_neutral(self):
        cleaned = hub._clean_portmap_rule({
            "id": "permanent", "name": "Permanent", "enabled": True, "mode": "6to4",
            "listenPort": 20000, "targetIpv4": "192.168.5.46", "targetPort": 443,
            "expiresAt": None, "leaseSeconds": 0,
        })
        self.assertIsNone(cleaned["expiresAt"])
        self.assertEqual(cleaned["leaseSeconds"], 0)

    def test_portmap_expiry_accepts_epoch_milliseconds_and_normalizes_to_seconds(self):
        cleaned = hub._clean_portmap_rule({
            "id": "millis", "name": "Millis", "enabled": True, "mode": "6to4",
            "listenPort": 20000, "targetIpv4": "192.168.5.46", "targetPort": 443,
            "expiresAt": 1_787_929_288_000, "leaseSeconds": 3600,
        })
        self.assertEqual(cleaned["expiresAt"], 1_787_929_288)

    def test_portmap_invalid_expiry_is_rejected_instead_of_becoming_permanent(self):
        with self.assertRaisesRegex(ValueError, "Unix Epoch"):
            hub._clean_portmap_rule({
                "id": "invalid-expiry", "name": "Invalid", "enabled": True, "mode": "6to4",
                "listenPort": 20000, "targetIpv4": "192.168.5.46", "targetPort": 443,
                "expiresAt": "2026-08-29 10:39:44", "leaseSeconds": 3600,
            })

    def test_legacy_portmap_wall_time_is_explicitly_parsed_as_beijing(self):
        expected = int(datetime(2026, 8, 29, 10, 39, 44, tzinfo=ZoneInfo("Asia/Shanghai")).timestamp())
        self.assertEqual(hub._portmap_time_epoch("2026-08-29 10:39:44"), expected)

    def test_portmap_transport_defaults_to_tcp_and_retains_ipv6_snapshot(self):
        payload = {
            "id": "map-ipv6-snapshot",
            "name": "NAS HTTPS",
            "enabled": True,
            "mode": "6to6",
            "listenPort": 20000,
            "targetMode": "ipv6_suffix",
            "targetIpv4": "",
            "targetIpv6": "2409:8a50:2e40:8dc0:a9e5:169d:a7c8:9bfe",
            "targetIpv6Snapshot": "2409:8a50:2e40:8dc0:a9e5:169d:a7c8:9bfe",
            "targetIpv6Suffix": "::a9e5:169d:a7c8:9bfe",
            "targetMac": "aa:bb:cc:dd:ee:ff",
            "targetPort": 443,
            "serviceType": "HTTPS",
            "leaseSeconds": 0,
            "maxConnections": 32,
            "idleTimeoutSec": 300,
        }
        cleaned = hub._clean_portmap_rule(payload)
        self.assertEqual(cleaned["transportProtocol"], "TCP")
        self.assertEqual(cleaned["targetIpv6Snapshot"], payload["targetIpv6Snapshot"])

    def test_portmap_udp_is_persisted_and_shares_port_only_with_tcp(self):
        udp = hub._clean_portmap_rule({
            "id": "map-udp", "name": "UDP", "enabled": True, "mode": "6to4",
            "listenPort": 20000, "targetMode": "ipv4", "targetIpv4": "192.168.5.46",
            "targetPort": 53, "transportProtocol": "UDP",
        })
        tcp = hub._clean_portmap_rule({
            "id": "map-tcp", "name": "TCP", "enabled": True, "mode": "6to4",
            "listenPort": 20000, "targetMode": "ipv4", "targetIpv4": "192.168.5.46",
            "targetPort": 53, "transportProtocol": "TCP",
        })
        self.assertEqual(udp["transportProtocol"], "UDP")
        hub._portmap_check_conflict([udp], tcp)
        with self.assertRaises(ValueError):
            hub._portmap_check_conflict([udp], {**udp, "id": "map-udp-2"})

    def test_portmap_udp_rule_survives_hub_document_reload(self):
        udp = hub._clean_portmap_rule({
            "id": "map-udp-reload", "name": "UDP reload", "enabled": True, "mode": "6to6",
            "listenPort": 20000, "targetMode": "ipv6_full", "targetIpv6": "2001:db8::53",
            "targetPort": 53, "transportProtocol": "UDP",
        })
        # The storage layer intentionally permits documents only below DATA_DIR.
        path = hub.DATA_DIR / "udp-portmaps-reload.json"
        with patch.object(hub, "PORTMAP_RULES_FILE", path):
            hub._save_portmap_rules([udp])
            document, loaded = hub._load_portmap_rules_document()
        self.assertTrue(loaded)
        self.assertEqual(document["rules"][0]["transportProtocol"], "UDP")

    def test_malformed_portmap_document_is_not_an_authoritative_empty_set(self):
        original = hub.PORTMAP_RULES_FILE.read_bytes() if hub.PORTMAP_RULES_FILE.exists() else None
        try:
            hub.PORTMAP_RULES_FILE.write_text("{malformed", encoding="utf-8")
            document, loaded = hub._load_portmap_rules_document()
            self.assertFalse(loaded)
            self.assertEqual(document["rules"], [])
        finally:
            if original is None:
                hub.PORTMAP_RULES_FILE.unlink(missing_ok=True)
            else:
                hub.PORTMAP_RULES_FILE.write_bytes(original)

    def test_malformed_portmap_document_never_queues_router_rule_deletion(self):
        original = hub.PORTMAP_RULES_FILE.read_bytes() if hub.PORTMAP_RULES_FILE.exists() else None
        queued = []
        try:
            hub.PORTMAP_RULES_FILE.write_text("{malformed", encoding="utf-8")
            with patch.object(hub, "check_hook_token", return_value=True), patch.object(
                hub, "_queue_portmap_command", side_effect=lambda *args, **kwargs: queued.append((args, kwargs))
            ):
                with hub.app.test_request_context(
                    "/api/router/portmaps/status",
                    method="POST",
                    json={"rules": [{"rule": {"id": "router-only"}, "runtime": {"id": "router-only"}}]},
                ):
                    response = hub.api_router_portmap_status()
            self.assertEqual(response.status_code, 200)
            self.assertEqual(queued, [])
        finally:
            if original is None:
                hub.PORTMAP_RULES_FILE.unlink(missing_ok=True)
            else:
                hub.PORTMAP_RULES_FILE.write_bytes(original)

    def test_portmap_router_aliases_collapse_to_primary_identity(self):
        with patch.object(hub, "primary_router_name", return_value="BE72"):
            self.assertEqual(hub._canonical_portmap_router("router"), "BE72")
            self.assertEqual(hub._canonical_portmap_router("BE72"), "BE72")
            self.assertEqual(hub._canonical_portmap_router("be72"), "BE72")

    def test_portmap_router_alias_does_not_merge_a_different_router(self):
        with patch.object(hub, "primary_router_name", return_value="BE72"):
            self.assertEqual(hub._canonical_portmap_router("Branch-Router"), "Branch-Router")

    def test_portmap_command_get_matches_canonical_command_to_legacy_agent(self):
        command = {"id": "cmd-be72", "router": "BE72", "action": "delete", "payload": {"id": "r1"}, "status": "pending", "attempts": 0}
        self._write_commands([command])
        with patch.object(hub, "PORTMAP_COMMANDS_FILE", self.command_path), patch.object(
            hub, "check_hook_token", return_value=True
        ), patch.object(hub, "primary_router_name", return_value="BE72"), hub.app.test_request_context(
            "/api/router/portmaps/commands?router=router"
        ):
            response = hub.api_router_portmap_commands()
        self.assertEqual([row["id"] for row in response.get_json()["commands"]], ["cmd-be72"])
        self.assertIsInstance(response.get_json()["serverEpoch"], int)

    def test_portmap_command_get_matches_legacy_command_to_canonical_agent(self):
        command = {"id": "cmd-router", "router": "router", "action": "delete", "payload": {"id": "r1"}, "status": "pending", "attempts": 0}
        self._write_commands([command])
        with patch.object(hub, "PORTMAP_COMMANDS_FILE", self.command_path), patch.object(
            hub, "check_hook_token", return_value=True
        ), patch.object(hub, "primary_router_name", return_value="BE72"), hub.app.test_request_context(
            "/api/router/portmaps/commands?router=BE72"
        ):
            response = hub.api_router_portmap_commands()
        self.assertEqual([row["id"] for row in response.get_json()["commands"]], ["cmd-router"])

    def test_portmap_command_get_does_not_deliver_a_different_router(self):
        command = {"id": "cmd-other", "router": "Branch-Router", "action": "delete", "payload": {"id": "r1"}, "status": "pending", "attempts": 0}
        self._write_commands([command])
        with patch.object(hub, "PORTMAP_COMMANDS_FILE", self.command_path), patch.object(
            hub, "check_hook_token", return_value=True
        ), patch.object(hub, "primary_router_name", return_value="BE72"), hub.app.test_request_context(
            "/api/router/portmaps/commands?router=router"
        ):
            response = hub.api_router_portmap_commands()
        self.assertEqual(response.get_json()["commands"], [])

    def test_portmap_delivery_exhaustion_becomes_failed_with_timeout(self):
        command = {"id": "cmd-timeout", "router": "BE72", "action": "delete", "payload": {"id": "r1"}, "status": "delivered", "attempts": 5, "deliveredEpoch": 100}
        self._write_commands([command])
        with patch.object(hub, "PORTMAP_COMMANDS_FILE", self.command_path), patch.object(
            hub, "check_hook_token", return_value=True
        ), patch.object(hub, "primary_router_name", return_value="BE72"), patch.object(
            hub.time, "time", return_value=116
        ), hub.app.test_request_context("/api/router/portmaps/commands?router=router"):
            response = hub.api_router_portmap_commands()
        saved = self._read_commands()[0]
        self.assertEqual(response.get_json()["commands"], [])
        self.assertEqual(saved["status"], "failed")
        self.assertEqual(saved["finishedEpoch"], 116)
        self.assertEqual(saved["retryState"], "exhausted")
        self.assertTrue(saved["timeout"])
        self.assertIn("timeout", saved["error"])

    def test_portmap_user_reactivation_resets_delivery_and_terminal_fields(self):
        command = {
            "id": "cmd-active", "router": "router", "action": "delete", "payload": {"id": "r1"},
            "status": "delivered", "attempts": 4, "deliveredAt": "old", "deliveredEpoch": 100,
            "finishedAt": "old", "finishedEpoch": 101, "retryState": "retrying", "timeout": True,
            "error": "old error", "result": {"ok": False},
        }
        self._write_commands([command])
        with patch.object(hub, "PORTMAP_COMMANDS_FILE", self.command_path), patch.object(
            hub, "primary_router_name", return_value="BE72"
        ), patch.object(hub.time, "time", return_value=200):
            result = hub._queue_portmap_command("delete", {"id": "r1"}, reactivate=True)
        self.assertEqual(result["id"], "cmd-active")
        self.assertEqual(result["router"], "router")
        self.assertEqual(result["status"], "pending")
        self.assertEqual(result["attempts"], 0)
        for key in ("deliveredEpoch", "finishedEpoch", "retryState", "timeout", "error", "result"):
            self.assertNotIn(key, result)

    def test_portmap_reconciliation_does_not_requeue_same_terminal_payload(self):
        command = {"id": "cmd-failed", "router": "BE72", "action": "delete", "payload": {"id": "r1"}, "status": "failed", "attempts": 5, "finishedEpoch": 150}
        self._write_commands([command])
        with patch.object(hub, "PORTMAP_COMMANDS_FILE", self.command_path), patch.object(
            hub, "primary_router_name", return_value="BE72"
        ), patch.object(hub.time, "time", return_value=200):
            result = hub._queue_portmap_command("delete", {"id": "r1"}, "router")
        self.assertEqual(result["id"], "cmd-failed")
        self.assertEqual(len(self._read_commands()), 1)

    def test_portmap_user_action_after_terminal_command_starts_clean_lifecycle(self):
        command = {"id": "cmd-failed", "router": "BE72", "action": "delete", "payload": {"id": "r1"}, "status": "failed", "attempts": 5, "finishedEpoch": 150, "error": "timeout"}
        self._write_commands([command])
        with patch.object(hub, "PORTMAP_COMMANDS_FILE", self.command_path), patch.object(
            hub, "primary_router_name", return_value="BE72"
        ), patch.object(hub.time, "time", return_value=200):
            result = hub._queue_portmap_command("delete", {"id": "r1"}, "router", reactivate=True)
        self.assertNotEqual(result["id"], "cmd-failed")
        self.assertEqual(result["status"], "pending")
        self.assertEqual(result["attempts"], 0)
        self.assertNotIn("error", result)

    def test_portmap_ack_uses_router_alias_and_records_agent_error(self):
        command = {"id": "cmd-ack", "router": "BE72", "action": "delete", "payload": {"id": "r1"}, "status": "delivered", "attempts": 1}
        self._write_commands([command])
        with patch.object(hub, "PORTMAP_COMMANDS_FILE", self.command_path), patch.object(
            hub, "check_hook_token", return_value=True
        ), patch.object(hub, "primary_router_name", return_value="BE72"), hub.app.test_request_context(
            "/api/router/portmaps/ack?router=router", method="POST",
            json={"acks": [{"id": "cmd-ack", "ok": False, "result": {"error": "bind failed"}}]},
        ):
            response = hub.api_router_portmap_ack()
        saved = self._read_commands()[0]
        self.assertEqual(response.get_json()["acknowledged"], 1)
        self.assertEqual(saved["status"], "failed")
        self.assertEqual(saved["error"], "bind failed")

    def test_portmap_ack_cannot_finish_another_router_or_overwrite_terminal_state(self):
        commands = [
            {"id": "cmd-other", "router": "Branch-Router", "action": "delete", "payload": {"id": "r1"}, "status": "delivered", "attempts": 1},
            {"id": "cmd-old", "router": "BE72", "action": "delete", "payload": {"id": "r2"}, "status": "failed", "attempts": 5, "error": "timeout"},
        ]
        self._write_commands(commands)
        with patch.object(hub, "PORTMAP_COMMANDS_FILE", self.command_path), patch.object(
            hub, "check_hook_token", return_value=True
        ), patch.object(hub, "primary_router_name", return_value="BE72"), hub.app.test_request_context(
            "/api/router/portmaps/ack?router=router", method="POST",
            json={"acks": [{"id": "cmd-other", "ok": True}, {"id": "cmd-old", "ok": True}]},
        ):
            response = hub.api_router_portmap_ack()
        saved = self._read_commands()
        self.assertEqual(response.get_json()["acknowledged"], 0)
    def test_resolve_agent_router_prefers_active_alias_and_fresh_agent(self):
        self.assertEqual(hub._normalize_router_alias("Ruijie BE72"), "be72")
        self.assertEqual(hub._normalize_router_alias("Ruijie-BE72"), "be72")
        self.assertEqual(hub._normalize_router_alias("BE72"), "be72")

        with patch.object(hub, "primary_router_name", return_value="Ruijie BE72"):
            self.assertEqual(hub._canonical_portmap_router("BE72"), "Ruijie BE72")

        stale_time = time.time() - 86400 * 14
        fresh_time = time.time() - 10
        mock_statuses = {
            "Ruijie BE72": {"version": "0.2.28", "lastSeenAt": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(stale_time))},
            "BE72": {"version": "0.2.46", "lastSeenAt": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(fresh_time))},
        }
        with patch.object(hub, "load_json", return_value=mock_statuses):
            resolved = hub.resolve_agent_router("Ruijie BE72")
            self.assertEqual(resolved, "BE72")


if __name__ == "__main__":
    unittest.main()
