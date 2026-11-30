import concurrent.futures
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import labprobe_storage
from labprobe_storage import SQLiteStore


class SQLiteRetentionTests(unittest.TestCase):
    def make_store(self):
        temp = tempfile.TemporaryDirectory()
        base = Path(temp.name)
        store = SQLiteStore(base / "data", base / "backups")
        store.initialize()
        return temp, store, base / "data"

    def revision_count(self, store):
        with store.connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM revisions").fetchone()[0])

    def test_runtime_documents_do_not_create_revisions(self):
        temp, store, data = self.make_store()
        self.addCleanup(temp.cleanup)
        self.addCleanup(store.close)
        baseline = self.revision_count(store)
        for idx in range(5):
            store.save(data / "device_archive.json", {"mac": {"rssi": -40 - idx}})
            store.save(data / "portmap_history.json", {"rule": [{"time": idx}]})
            store.save(data / "router_dashboard.json", {"cpu": idx})
        self.assertEqual(self.revision_count(store), baseline)
        self.assertEqual(store.load(data / "router_dashboard.json", {}), {"cpu": 4})

    def test_device_metrics_do_not_create_revisions_but_identity_changes_do(self):
        temp, store, data = self.make_store()
        self.addCleanup(temp.cleanup)
        self.addCleanup(store.close)
        first = {
            "onlineDeviceCount": 1,
            "total": 1,
            "online": [{"mac": "02:00:00:00:00:01", "ip": "192.168.1.2", "rssi": -40, "dailyDown": 100}],
            "watched": [],
        }
        store.save(data / "devices.json", first)
        after_first = self.revision_count(store)
        metrics_only = {
            **first,
            "online": [{"mac": "02:00:00:00:00:01", "ip": "192.168.1.2", "rssi": -65, "dailyDown": 9999}],
        }
        store.save(data / "devices.json", metrics_only)
        self.assertEqual(self.revision_count(store), after_first)
        changed_ip = {
            **metrics_only,
            "online": [{"mac": "02:00:00:00:00:01", "ip": "192.168.1.3", "rssi": -65, "dailyDown": 9999}],
        }
        store.save(data / "devices.json", changed_ip)
        self.assertEqual(self.revision_count(store), after_first + 1)

    def test_status_timestamps_and_embedded_device_metrics_do_not_create_revisions(self):
        temp, store, data = self.make_store()
        self.addCleanup(temp.cleanup)
        self.addCleanup(store.close)
        first = {
            "updatedAt": "2026-07-20 10:00:00",
            "router": {"wanIpv6": "2400::1", "devicesUpdatedAt": "2026-07-20 10:00:00"},
            "devices": [{"mac": "02:00:00:00:00:01", "rssi": -40, "dailyDown": 100}],
        }
        store.save(data / "state.json", first)
        after_first = self.revision_count(store)
        metrics_only = {
            "updatedAt": "2026-07-20 10:01:00",
            "router": {"wanIpv6": "2400::1", "devicesUpdatedAt": "2026-07-20 10:01:00"},
            "devices": [{"mac": "02:00:00:00:00:01", "rssi": -70, "dailyDown": 10000}],
        }
        store.save(data / "state.json", metrics_only)
        self.assertEqual(self.revision_count(store), after_first)
        changed_address = {
            **metrics_only,
            "router": {"wanIpv6": "2400::2", "devicesUpdatedAt": "2026-07-20 10:02:00"},
        }
        store.save(data / "state.json", changed_address)
        self.assertEqual(self.revision_count(store), after_first + 1)

    def test_concurrent_saves_are_serialized_by_sqlite_without_lost_updates(self):
        temp, store, data = self.make_store()
        self.addCleanup(temp.cleanup)
        self.addCleanup(store.close)
        path = data / "settings.json"
        baseline = self.revision_count(store)

        def write(value):
            return store.save(path, {"value": value})

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            revisions = list(pool.map(write, range(80)))

        self.assertEqual(len(set(revisions)), 80)
        self.assertEqual(self.revision_count(store), baseline + 80)
        self.assertIn(store.load(path, {})["value"], range(80))

    def test_connections_are_reused_and_unchanged_save_skips_json_decode(self):
        temp, store, data = self.make_store()
        self.addCleanup(temp.cleanup)
        self.addCleanup(store.close)
        path = data / "settings.json"
        value = {"keep": True}
        store.save(path, value)
        with store.connect() as first:
            first_id = id(first)
        with store.connect() as second:
            self.assertEqual(id(second), first_id)
        with patch.object(labprobe_storage.json, "loads", side_effect=AssertionError("unchanged document decoded")):
            store.save(path, value)

    def test_read_many_returns_documents_and_revision_from_one_connection(self):
        temp, store, data = self.make_store()
        self.addCleanup(temp.cleanup)
        self.addCleanup(store.close)
        state_path = data / "state.json"
        events_path = data / "events.json"
        store.save(state_path, {"router": {"name": "BE72"}})
        store.save(events_path, [{"id": 1, "type": "test"}])
        documents, revision = store.read_many({state_path: {}, events_path: []})
        self.assertEqual(documents[state_path], {"router": {"name": "BE72"}})
        self.assertEqual(documents[events_path], [{"id": 1, "type": "test"}])
        self.assertEqual(revision, store.revision_info()["revision"])

    def test_event_revision_payload_drops_nested_raw_diagnostics(self):
        temp, store, data = self.make_store()
        self.addCleanup(temp.cleanup)
        self.addCleanup(store.close)
        path = data / "events.json"
        store.save(path, [{"id": 1, "type": "device_online", "device": {"mac": "02:00:00:00:00:01", "raw": {"large": "x" * 1000}}}])
        changes = store.changes_since(0)["changes"]
        event = next(change for change in changes if change["entity"] == "event")
        self.assertNotIn("raw", event["payload"]["device"])

    def test_load_does_not_wait_for_document_write_lock(self):
        temp, store, data = self.make_store()
        self.addCleanup(temp.cleanup)
        self.addCleanup(store.close)
        path = data / "settings.json"
        store.save(path, {"keep": True})
        entered = threading.Event()
        release = threading.Event()
        finished = threading.Event()
        result = {}

        def hold_lock():
            with store._lock:
                entered.set()
                release.wait(timeout=2)

        def read_document():
            result["value"] = store.load(path, None)
            finished.set()

        owner = threading.Thread(target=hold_lock, daemon=True)
        owner.start()
        self.assertTrue(entered.wait(timeout=1))
        reader = threading.Thread(target=read_document, daemon=True)
        reader.start()
        try:
            self.assertTrue(finished.wait(timeout=1))
            self.assertEqual(result["value"], {"keep": True})
        finally:
            release.set()
            owner.join(timeout=1)
            reader.join(timeout=1)

    def test_checkpoint_runs_without_document_lock(self):
        temp, store, data = self.make_store()
        self.addCleanup(temp.cleanup)
        self.addCleanup(store.close)
        called = []

        def checkpoint():
            self.assertFalse(store._lock._is_owned())
            called.append(True)

        with patch.object(store, "_checkpoint_if_due", side_effect=checkpoint):
            store.save(data / "settings.json", {"keep": True})
        self.assertEqual(called, [True])

    def test_revision_row_cap_requests_full_sync_for_old_cursor(self):
        temp, store, data = self.make_store()
        self.addCleanup(temp.cleanup)
        self.addCleanup(store.close)
        old_max = labprobe_storage.REVISION_MAX_ROWS
        old_interval = labprobe_storage.REVISION_PRUNE_INTERVAL_SEC
        labprobe_storage.REVISION_MAX_ROWS = 500
        labprobe_storage.REVISION_PRUNE_INTERVAL_SEC = 30
        try:
            for idx in range(620):
                store.save(data / "settings.json", {"value": idx})
            with store.connect() as conn:
                store._prune_revisions(conn, force=True)
            info = store.revision_info()
            self.assertLessEqual(info["revision"] - info["oldestRevision"] + 1, 500)
            self.assertTrue(store.changes_since(0)["fullRequired"])
            self.assertFalse(store.changes_since(info["oldestRevision"] - 1)["fullRequired"])
        finally:
            labprobe_storage.REVISION_MAX_ROWS = old_max
            labprobe_storage.REVISION_PRUNE_INTERVAL_SEC = old_interval


if __name__ == "__main__":
    unittest.main()
