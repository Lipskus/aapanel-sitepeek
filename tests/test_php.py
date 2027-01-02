import json
from pathlib import Path
import socket
import stat
import struct
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from plugin.sitepeek import runtime as rt


CONFIG = "[global]\n[www]\nlisten = 127.0.0.1:9084\npm.status_path = /phpfpm_84_status\n"
STATS = {"active processes": 1, "idle processes": 2, "slow requests": 9,
         "listen queue": 0, "max children reached": 1}


def site(stack="nginx"):
    return dict(stack=stack, root="distinct", binding="distinct", domains=2)


def worker(script="/web/a/index.php", pid=7, start=21, count=4, state="Idle"):
    return {"script": script, "start time": start, "pid": pid, "requests": count,
            "request duration": 40000, "state": state, "request uri": "/secret?private=1"}


def status(*workers):
    return dict(STATS, processes=list(workers))


class PHP(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.enterContext(patch.object(rt, "PHP_HOME", self.base))
        self.enterContext(patch.object(rt, "PANEL", self.base))
        self.rows = [(7, "a.example", "/web/a", "1"), (8, "b.example", "/web/b", "1")]
        self.sites = [site(), site("apache")]
        self.conf = self.base / "84/etc/php-fpm.conf"
        self.log = self.base / "84/var/log/slow.log"
        self.conf.parent.mkdir(parents=True)
        self.log.parent.mkdir(parents=True)
        self.conf.write_text(CONFIG + f"slowlog = {self.log}\n")

    def observe(self, *responses):
        with patch.object(rt, "status_read", side_effect=responses):
            return rt.php_evidence(self.rows, self.sites)[0]

    def test_shared_pool_no_duplicate_alias_or_worker(self):
        data = status(worker(), worker("/web/b/job.php", pid=9),
                      worker(pid=11, state="Running"), worker(pid=15, script="-"))
        pool = self.observe(data, data)
        self.assertEqual(pool["repeated"], 2)
        self.assertEqual(len(pool["samples"]), 2)
        self.assertTrue(all(set(r) == {"site", "us"} for r in pool["samples"]))
        self.assertEqual(pool["latest"], STATS)
        self.assertEqual([s["php"]["samples"] for s in self.sites], [1, 1])
        for secret in ("/web/", "private", "pid", ".php", "secret"):
            self.assertNotIn(secret, json.dumps([pool, self.sites]))

    def test_recycled_pid_and_new_counter(self):
        self.observe(status(worker(), worker(pid=8)),
                     status(worker(start=22), worker(pid=8, count=5)))
        self.assertEqual(self.sites[0]["php"]["samples"], 4)

    def test_slowlog_independent_of_live_status(self):
        self.log.write_text("".join(
            f"\n[01-Jan-2027 12:00:00] [pool www] pid 7\nscript_filename = {script}\n"
            "[0x000] query() /private/secret.php:1\n"
            for script in ("/web/a/a.php", "/web/a/a.php", "/web/b/b.php", "/web/ab/x.php")))
        pool = self.observe(TimeoutError())
        self.assertEqual((pool["status"], pool["traces"], pool["unmatched"]), ("unavailable", 4, 1))
        self.assertEqual([s["php"]["traces"] for s in self.sites], [2, 1])
        self.assertNotIn("secret", str(pool))

    def test_ambiguous_paths(self):
        for other in ("/web/a", "/web/a/", "/web/a/sub", "/web"):
            resolve = rt.owner_index([self.rows[0], (8, "b", other, "1")], self.sites)
            self.assertIsNone(resolve("/web/a/sub/index.php"))
        resolve = rt.owner_index(self.rows, self.sites)
        for path in ("/web/ab/i.php", "/web/a/../b/i.php", "/web/a//i.php", "-", None):
            self.assertIsNone(resolve(path))
        self.sites[0]["binding"] = "shared"
        self.assertIsNone(rt.owner_index(self.rows, self.sites)("/web/a/i.php"))

    def test_missing_and_malformed_status(self):
        pool = self.observe(status(worker()), {"processes": []})
        self.assertEqual((pool["status"], pool["snapshots"]), ("partial", 1))
        self.assertEqual(pool["slowlog"], "unavailable")
        with self.assertRaises(ValueError):
            rt.workers(status(worker(pid=True)))
        with self.assertRaises(ValueError):
            rt.workers(status(*[worker()] * 513))

    def test_no_read_for_wrong_endpoint(self):
        for bad in ("0.0.0.0:9084", "127.0.0.1:8080", "/tmp/other.sock", "remote:9084"):
            self.assertIsNone(rt.endpoint("84", CONFIG.replace("127.0.0.1:9084", bad)))
        for extra in ("include = pool.d/*", "[other]", "listen = 127.0.0.1:9084"):
            self.assertIsNone(rt.endpoint("84", CONFIG + extra))
        self.assertIsNone(rt.endpoint("84", CONFIG.replace("_status", "_other")))
        self.conf.write_text(CONFIG.replace("9084", "9443") + "slowlog = /other\n")
        self.log.write_text("secret")
        self.assertEqual(self.observe()["slowlog"], "unavailable")

    def test_no_probe_on_lsapi(self):
        path = self.base / "vhost/openlitespeed/detail/a.example.conf"
        path.parent.mkdir(parents=True)
        path.write_text("scripthandler {\n add lsapi:lab php\n}\n")
        sites = [site("openlitespeed")]
        with patch.object(rt, "status_read", side_effect=AssertionError):
            self.assertEqual(rt.php_evidence(self.rows[:1], sites), [])
        self.assertEqual(sites[0]["php"], {"mode": "LSAPI"})
        path.write_text("# add lsapi:disabled php")
        rt.php_evidence(self.rows[:1], sites)
        self.assertEqual(sites[0]["php"], {"mode": "unverified"})

    def test_unix_transport_fragmentation(self):
        address = rt.endpoint("84", CONFIG.replace("127.0.0.1:9084", "/tmp/php-cgi-84.sock"))
        self.assertEqual(address, "/tmp/php-cgi-84.sock")
        body = b"Content-Type: application/json\r\n\r\n" + json.dumps(status()).encode()
        stream = bytearray(struct.pack("!BBHHBB", 1, 6, 1, len(body), 0, 0) + body +
                           struct.pack("!BBHHBB", 1, 3, 1, 8, 0, 0) + bytes(8))
        def read(length):
            result = stream[:min(length, 3)]
            del stream[:len(result)]
            return result
        meta = SimpleNamespace(st_mode=stat.S_IFSOCK, st_uid=0, st_dev=1, st_ino=2)
        with patch.object(rt.os, "lstat", return_value=meta), patch.object(rt.socket, "socket") as make:
            conn = make.return_value.__enter__.return_value
            conn.getsockopt.return_value = struct.pack("3i", 1, 0, 0)
            conn.recv.side_effect = read
            self.assertEqual(rt.status_read("84", address, time.monotonic()+1), status())
            make.assert_called_once_with(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.connect.assert_called_once_with(address)
            self.assertIn(b"/phpfpm_84_status?json&full", conn.sendall.call_args.args[0])
            meta.st_uid = 1000
            with self.assertRaises(ValueError):
                rt.status_read("84", address, time.monotonic()+1)

    def test_status_and_slow_reasons_are_independent(self):
        for exc, reason in [(TimeoutError(), "timeout"), (ConnectionRefusedError(), "refused"),
                            (PermissionError("/private"), "denied"), (ValueError(), "unverified")]:
            pool = self.observe(exc)
            self.assertEqual((pool["status_reason"], pool["slow_reason"]), (reason, "missing"))
            self.assertNotIn("/private", json.dumps(pool))
        self.conf.write_text(CONFIG.replace("127.0.0.1:9084", "/tmp/php-cgi-84.sock"))
        pool = self.observe(rt.SocketIdentityError())
        self.assertEqual((pool["transport"], pool["status_reason"]), ("unix", "socket_identity"))
        self.conf.write_text(CONFIG + "include = extra.conf")
        self.assertEqual(self.observe()["status_reason"], "configuration")

    def test_slowlog_symlink_or_incomplete(self):
        self.log.symlink_to(self.conf)
        self.assertEqual(self.observe(TimeoutError())["slowlog"], "unavailable")
        self.log.unlink()
        self.log.write_text("[01-Jan-2027 12:00:00] [pool www] pid 8\nscript_filename = /web/a/incomplete")
        self.assertEqual(self.observe(TimeoutError())["slowlog"], "partial")

    def test_manual_opt_in_only(self):
        with patch.object(rt, "registry", return_value=(self.rows, [(7,"a"),(8,"b")])), \
                patch.object(rt, "php_evidence", side_effect=AssertionError):
            self.assertIsNone(rt.get_info()["data"]["pools"])

    def test_pool_child_limit(self):
        self.assertEqual(rt.child_limit(CONFIG+"pm.max_children = 24 ; documented"),24)
        for value in ("0", "24x", "-4", "$secret", "4\npm.max_children=1"):
            self.assertIsNone(rt.child_limit(CONFIG+"pm.max_children="+value))
        self.conf.write_text(CONFIG+"pm.max_children = 24\ninclude = /tmp/*.conf")
        self.assertNotIn("child_limit",self.observe())

    def test_slow_script_group_privacy(self):
        self.log.write_text("".join(
            f"[01-Jan-2027 12:00:00] [pool www] pid 7\nscript_filename = /web/a/{script}\n\n"
            for script in ("index.php", "private/index.php", "wp-admin/admin-ajax.php")))
        self.observe(TimeoutError())
        self.assertEqual(self.sites[0]["php"]["scripts"],{"Index":1, "Other":1, "Admin AJAX":1})
        self.assertNotIn("private",str(self.sites))

    def test_components_before_display_cap(self):
        frames = "".join(f"[0x01] call() /web/a/wp-content/plugins/{slug}/x.php:1\n"
                         for slug in [*rt.WP_COMPONENTS["plugins"],"wordpress-seo","private"])
        self.log.write_text("[01-Jan-2027 12:00:00] [pool www] pid 7\nscript_filename = /web/a/index.php\n"
                            + frames + "[0x01] call() /web/a/wp-content/themes/astra/a.php:3\n")
        with patch.object(rt, "status_read", side_effect=TimeoutError):
            rt.php_evidence(self.rows,self.sites,components={})
        wp = self.sites[0]["wordpress"]
        self.assertGreater(len(wp["components"]),len(wp["labels"]))
        self.assertEqual(wp["components"]["Plugin · Yoast SEO"],1)
        self.assertEqual(wp["components"]["Theme · Astra"],1)
        self.assertNotIn("private",str(wp))
