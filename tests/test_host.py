import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from plugin.sitepeek import runtime, sitepeek_main as adapter


class Registry(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.panel = Path(temp.name)
        self.enterContext(patch.object(runtime, "PANEL", self.panel))
        self.db = self.panel / "data/default.db"
        self.db.parent.mkdir()
        conn = sqlite3.connect(self.db)
        self.addCleanup(conn.close)
        self.sql = conn.executescript
        self.sql("""
            CREATE TABLE sites(id INTEGER PRIMARY KEY,name TEXT,path TEXT,status TEXT);
            CREATE TABLE domain(pid INTEGER,name TEXT,port INTEGER);
            INSERT INTO sites VALUES(7,'shop.example','/private/shop','1');
            INSERT INTO domain VALUES(7,'shop.example',80),(7,'SHOP.example.',443),
                                     (7,'www.shop.example',80);
        """)

    def config(self, stack):
        file = self.panel / "vhost" / stack / "shop.example.conf"
        file.parent.mkdir(parents=True, exist_ok=True)
        file.touch()
        return file

    def test_scoped_read(self):
        before = self.db.read_bytes()
        self.config("apache")
        self.assertEqual(runtime.inventory(), [dict(site="Site 7", stack="apache",
            domains=2, binding="distinct", root="distinct", state="enabled")])
        self.assertEqual(before, self.db.read_bytes())
        self.assertEqual(list(self.db.parent.iterdir()), [self.db])

    def test_shared(self):
        self.sql("""INSERT INTO sites VALUES(8,'two.example','/private//shop/','0');
                    INSERT INTO domain VALUES(8,'WWW.shop.example.',443);""")
        sites = runtime.inventory()
        self.assertTrue(all(s["root"] == s["binding"] == "shared" for s in sites))
        self.assertEqual(sites[1]["state"], "disabled")

    def test_missing_and_ambiguous(self):
        self.assertEqual(runtime.inventory()[0]["stack"], "unknown")
        self.config("openlitespeed")
        self.assertEqual(runtime.inventory()[0]["stack"], "unknown")
        self.config("openlitespeed/detail")
        self.assertEqual(runtime.inventory()[0]["stack"], "openlitespeed")
        self.config("nginx")
        self.assertEqual(runtime.inventory()[0]["stack"], "ambiguous")

    def test_links_and_traversal(self):
        file = self.config("nginx")
        file.unlink()
        file.symlink_to(self.db)
        self.assertEqual(runtime.inventory()[0]["stack"], "unknown")
        file.unlink()
        file.touch()
        file.parent.rename(self.panel / "outside")
        file.parent.symlink_to(self.panel / "outside")
        self.assertEqual(runtime.inventory()[0]["stack"], "unknown")
        with patch.object(runtime, "regular", side_effect=AssertionError):
            self.assertEqual(runtime.stack_for("../private"), "unknown")

    def test_linked_db(self):
        target = self.db.rename(self.panel / "other")
        self.db.symlink_to(target)
        self.assertEqual(runtime.get_info()["code"], "inventory_unavailable")

    def test_wal(self):
        self.sql("PRAGMA journal_mode=WAL;")
        with patch.object(sqlite3, "connect", side_effect=AssertionError):
            self.assertEqual(runtime.get_info()["code"], "inventory_unavailable")

    def test_capacity(self):
        for name, value in (("SITE_LIMIT", 0), ("DOMAIN_LIMIT", 2)):
            with patch.object(runtime, name, value):
                self.assertEqual(runtime.get_info(), dict(ok=False, code="limit"))

    def test_empty_or_invalid(self):
        self.sql("DELETE FROM sites")
        self.assertEqual(runtime.get_info()["code"], "inventory_unavailable")
        self.sql("DELETE FROM domain")
        self.assertEqual(runtime.inventory(), [])
        self.sql("DROP TABLE sites")
        self.assertEqual(runtime.get_info()["code"], "inventory_unavailable")


class Access(unittest.TestCase):
    def setUp(self):
        self.headers = {"x-http-token": "test", "X-DevKit-Version": "0.9.3"}
        self.session = {"login": True, "uid": 1}
        self.request = SimpleNamespace(method="POST", headers=self.headers)
        self.enterContext(patch.dict(sys.modules, {
            "flask": SimpleNamespace(request=self.request, session=self.session),
            "public": SimpleNamespace(get_csrf_sess_html_token_value=lambda: "test"),
        }))
        self.call = adapter.sitepeek_main().get_info

    def test_reject_before_metadata(self):
        with patch.object(adapter, "Path", side_effect=AssertionError):
            for bad in ({"uid": True}, {"uid": 2}, {"uid": None}, {"login": 1},
                        {"login": False}, {"tmp_login": True}):
                with patch.dict(self.session, bad):
                    self.assertEqual(self.call(None), dict(ok=False, code="denied"))
            for token in ("", "wrong"):
                with patch.dict(self.headers, {"x-http-token": token}):
                    self.assertEqual(self.call(None)["code"], "denied")
            self.request.method = "GET"
            self.assertEqual(self.call(None)["code"], "denied")

    def test_version_before_registry(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
                adapter, "__file__", directory + "/sitepeek_main.py"), patch.object(
                sqlite3, "connect") as connect:
            folder = Path(directory)
            info = folder / "info.json"
            code = folder / "runtime.py"
            self.assertEqual(self.call(None)["code"], "metadata")
            info.write_text(json.dumps(dict(name="sitepeek", versions="0.9.3")))
            self.assertEqual(self.call(None)["code"], "runtime_unavailable")
            code.write_text(Path(runtime.__file__).read_text())
            for ui, installed, backend in (("", "0.9.3", "0.9.3"), ("0.9.3", "0.2.0", "0.9.3"),
                    ("0.9.3", "0.9.3", "0.2.0"), ("0.2.0", "0.2.0", "0.2.0")):
                self.headers["X-DevKit-Version"] = ui
                code.write_text(Path(runtime.__file__).read_text().replace("0.9.3", backend))
                info.write_text(json.dumps(dict(name="sitepeek", versions=installed,
                                                runtime_sha256=hashlib.sha256(code.read_bytes()).hexdigest())))
                self.assertEqual(self.call(None)["code"], "version_mismatch")
            connect.assert_not_called()

    def test_unknown_preset_rejected_before_inventory_or_history(self):
        with patch.object(sqlite3,"connect") as connect:
            for preset in ("", "Quiet", "0", "sensitive,quiet", "../private"):
                for window in (None,"1h"):
                    self.headers["X-SitePeek-Preset"] = preset
                    self.headers["X-SitePeek-History"] = window
                    self.assertEqual(self.call(None)["code"],"invalid_preset")
            connect.assert_not_called()


class CandidateIntegrity(unittest.TestCase):
    def test_owner_and_metadata_must_stay_trusted(self):
        path = Path(adapter.__file__)
        meta = path.stat()
        with patch.object(adapter.os, "geteuid", return_value=meta.st_uid + 1):
            with self.assertRaises(ValueError):
                adapter._component(path, 131072)
        changed = SimpleNamespace(st_size=meta.st_size, st_ctime_ns=meta.st_ctime_ns + 1)
        with patch.object(adapter.os, "fstat", side_effect=[meta, changed]):
            with self.assertRaises(ValueError):
                adapter._component(path, 131072)

    def test_same_second_different_offsets_and_hints(self):
        from functools import lru_cache
        epoch = lru_cache(maxsize=256)(runtime.log_epoch)
        line = b'127.0.0.1 - - [01/Jan/2027:00:00:00 +0100] "GET / HTTP/1.1" 200 7 "-" "curl/8"'
        a = runtime.record(line, False, True, epoch, hints=False)
        b = runtime.record(line, False, True, epoch)
        c = runtime.record(line.replace(b"+0100", b"-0100"), False, True, epoch)
        self.assertEqual((a[:-1], a[-1], b[-1]), (b[:-1], False, True))
        self.assertEqual(c[0] - a[0], 7200)
        self.assertEqual(epoch.cache_info().hits, 1)
        with self.assertRaises(ValueError):
            runtime.record(line.replace(b"+0100", b"+2500"), False, True, epoch)
