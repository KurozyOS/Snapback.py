"""Tests for snapback.ResultStore / ScanResult (stdlib unittest, no extra deps)."""
import asyncio
import os
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import snapback
from snapback import ResultStore, ScanResult


class ResultStoreTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "snapback.db")

    def tearDown(self):
        self.tmp.cleanup()

    def open_store(self):
        return ResultStore.open(self.db_path)


class TestSchema(ResultStoreTestBase):
    def test_creates_schema(self):
        store = self.open_store()
        cols = [r[1] for r in store.conn.execute("PRAGMA table_info(results)").fetchall()]
        for col in ("url", "final_url", "status", "screenshot_path", "html_path",
                    "notes", "is_flagged", "is_login", "technology", "successful_creds"):
            self.assertIn(col, cols)
        store.close()

    def test_migrates_legacy_emails_column(self):
        # Build a legacy DB by hand with an 'emails' column
        conn = sqlite3.connect(self.db_path)
        conn.execute('''
            CREATE TABLE results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL UNIQUE,
                status TEXT,
                screenshot_path TEXT,
                html_path TEXT,
                notes TEXT,
                emails TEXT,
                is_flagged INTEGER DEFAULT 0,
                is_login INTEGER DEFAULT 0,
                technology TEXT,
                successful_creds TEXT
            )
        ''')
        conn.execute("INSERT INTO results (url, status, emails) VALUES ('http://a', 'Success', 'x@y.z')")
        conn.commit()
        conn.close()

        store = self.open_store()
        cols = [r[1] for r in store.conn.execute("PRAGMA table_info(results)").fetchall()]
        self.assertNotIn("emails", cols)
        # Data preserved
        row = store.get("http://a")
        self.assertIsNotNone(row)
        self.assertEqual(row.status, "Success")
        store.close()

    def test_adds_missing_columns_to_old_schema(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute('''
            CREATE TABLE results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL UNIQUE,
                status TEXT,
                screenshot_path TEXT,
                html_path TEXT,
                notes TEXT,
                is_flagged INTEGER DEFAULT 0
            )
        ''')
        conn.commit()
        conn.close()
        store = self.open_store()
        cols = [r[1] for r in store.conn.execute("PRAGMA table_info(results)").fetchall()]
        for col in ("is_login", "technology", "successful_creds", "final_url"):
            self.assertIn(col, cols)
        store.close()


class TestWrites(ResultStoreTestBase):
    def test_success_upsert(self):
        store = self.open_store()
        asyncio.run(store.write_success(
            "http://a", "http://a/final", "/tmp/a.png", "/tmp/a.html",
            1, {"vendor": "V", "display": "V P"}, "admin:admin"))
        row = store.get("http://a")
        self.assertEqual(row.status, "Success")
        self.assertEqual(row.final_url, "http://a/final")
        self.assertEqual(row.is_login, 1)
        self.assertEqual(row.successful_creds, "admin:admin")
        store.close()

    def test_error_upsert(self):
        store = self.open_store()
        asyncio.run(store.write_error("http://b", "boom"))
        row = store.get("http://b")
        self.assertEqual(row.status, "Error")
        self.assertEqual(row.notes, "boom")
        store.close()

    def test_rescan_upsert_updates_same_row(self):
        store = self.open_store()
        asyncio.run(store.write_error("http://c", "first failure"))
        asyncio.run(store.write_success(
            "http://c", "http://c", "/tmp/c.png", "/tmp/c.html", 0, None, None))
        rows = store.query("url = 'http://c'")
        self.assertEqual(len(rows), 1)  # url UNIQUE: same row updated
        self.assertEqual(rows[0]["status"], "Success")
        store.close()

    def test_concurrent_writes_under_lock(self):
        store = self.open_store()

        async def write_many():
            await asyncio.gather(*[
                store.write_success(f"http://h{i}", None, None, None, 0, None, None)
                for i in range(25)
            ])

        asyncio.run(write_many())
        rows = store.query("status = 'Success'")
        self.assertEqual(len(rows), 25)
        store.close()


class TestSyncMethods(ResultStoreTestBase):
    def _seed(self, store):
        asyncio.run(store.write_success("http://ok", None, None, None, 0, None, None))
        asyncio.run(store.write_error("http://bad", "nope"))

    def test_flag_note_login_updates(self):
        store = self.open_store()
        self._seed(store)
        row_id = store.query("url = 'http://ok'")[0]["id"]

        store.set_flagged(row_id, 1)
        self.assertEqual(store.get("http://ok").is_flagged, 1)

        store.toggle_flag(row_id)
        self.assertEqual(store.get("http://ok").is_flagged, 0)
        store.toggle_flag(row_id)
        self.assertEqual(store.get("http://ok").is_flagged, 1)

        store.set_note(row_id, "hello")
        self.assertEqual(store.get("http://ok").notes, "hello")

        store.toggle_login(row_id)
        self.assertEqual(store.get("http://ok").is_login, 1)
        store.toggle_login(row_id)
        self.assertEqual(store.get("http://ok").is_login, 0)
        store.close()

    def test_rescan_error_urls_returns_only_errors(self):
        store = self.open_store()
        self._seed(store)
        self.assertEqual(store.rescan_error_urls(), ["http://bad"])
        store.close()

    def test_flagged_results(self):
        store = self.open_store()
        self._seed(store)
        row_id = store.query("url = 'http://ok'")[0]["id"]
        store.set_flagged(row_id, 1)
        flagged = store.flagged_results()
        self.assertEqual([r["url"] for r in flagged], ["http://ok"])
        store.close()

    def test_stats(self):
        store = self.open_store()
        self._seed(store)
        stats = store.stats()
        self.assertEqual(stats["total"], 2)
        self.assertEqual(stats["success"], 1)
        self.assertEqual(stats["failed"], 1)
        store.close()


class TestTechnologyJson(ResultStoreTestBase):
    def test_round_trip(self):
        store = self.open_store()
        tech = {"vendor": "V", "product": "P", "display": "V P"}
        asyncio.run(store.write_success("http://t", None, None, None, 0, tech, None))
        row = store.get("http://t")
        self.assertEqual(row.technology, tech)
        # Raw column still holds JSON text
        raw = store.query("url = 'http://t'")[0]["technology"]
        self.assertIsInstance(raw, str)
        store.close()

    def test_decode_helper(self):
        self.assertIsNone(ResultStore.decode_technology(None))
        self.assertIsNone(ResultStore.decode_technology(""))
        self.assertIsNone(ResultStore.decode_technology("{not json"))
        # Non-dict JSON payloads decode to None (old code fell back to 'N/A')
        self.assertIsNone(ResultStore.decode_technology('"5"'))
        self.assertIsNone(ResultStore.decode_technology("[1, 2]"))
        self.assertEqual(ResultStore.decode_technology('{"a": 1}'), {"a": 1})

    def test_get_missing_url_returns_none(self):
        store = self.open_store()
        self.assertIsNone(store.get("http://nope"))
        store.close()


if __name__ == "__main__":
    unittest.main()
