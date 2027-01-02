import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from plugin.sitepeek import runtime as rt


NOW = 1798761620  # 2027-01-01 00:00:20 UTC


def line(stamp="01/Jan/2027:00:00:00 +0000", code=200, size=23):
    return (f'192.0.2.1 - - [{stamp}] "GET /secret?token=private HTTP/1.1" '
            f'{code} {size} "-" "fixture"\n').encode()


class Traffic(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.enterContext(patch.object(rt, "PANEL", self.base))
        self.enterContext(patch.object(rt, "LOGS", self.base / "logs"))
        rt.LOGS.mkdir()
        self.path = rt.LOGS / "a.example.log"
        self.path.write_bytes(line())
        self.cfg = self.config("a.example", "access_log /www/wwwlogs/a.example.log combined;")

    def config(self, name, text, stack="nginx"):
        path = self.base / "vhost" / stack / (name + ".conf")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def report(self, names=("a.example",)):
        sites = [{"stack": "nginx"} for _ in names]
        rt.traffic(list(enumerate(names)), sites, NOW)
        return sites[0]["traffic"]

    def test_utc_minutes_rotation_and_boundaries(self):
        self.path.write_bytes(line() + line("01/Jan/2027:05:30:20 +0530", 499, "-")
                              + line("01/Jan/2027:00:00:21 +0000", 500))
        old = Path(str(self.path) + ".1")
        old.write_bytes(line("31/Dec/2026:18:01:00 -0500", 404, 17)
                        + line("31/Dec/2026:23:00:59 +0000", 503))
        t = self.report()
        self.assertEqual(t, dict(requests=3, statuses={200: 1, 499: 1, 404: 1},
            peak=2, peak_utc=NOW-20, observed_minutes=2, skipped=0, truncated=False,
            body_bytes=40, files=2, state="observed", proxy_hint=False))
        self.assertFalse(any(x in json.dumps(t) for x in ("192.", "private", "secret", "example")))

    def test_partial_and_missing(self):
        self.path.write_bytes(line() + b"bad\n" + line()[:-1])
        t = self.report()
        self.assertEqual((t["requests"], t["skipped"], t["state"]), (1, 1, "partial"))
        self.path.write_bytes(b"")
        self.assertEqual(self.report()["state"], "no observations")
        self.path.unlink()
        self.assertEqual(self.report(), dict(state="unavailable", reason="missing", proxy_hint=False))

    def test_limits(self):
        self.path.write_bytes(b"z" * 500 + b"\n" + line())
        with patch.object(rt, "TAIL", len(line()) + 8):
            t = self.report()
            self.assertTrue(t["truncated"])
            self.assertEqual(t["requests"], 1)
        with patch.object(rt, "TOTAL", 0):
            self.assertEqual(self.report()["state"], "budget")
        self.cfg.write_bytes(b"x" * (rt.CONFIG_LIMIT + 1))
        self.assertEqual(self.report()["state"], "unverified")

    def test_shared_even_with_unsupported_format(self):
        for suffix in ("", ".1"):
            self.config("b.example", "access_log /www/wwwlogs/a.example.log" + suffix + " custom;")
            with patch.object(rt, "sample", side_effect=AssertionError):
                self.assertEqual(self.report(["a.example", "b.example"])["state"], "shared")

    def test_proxy_is_one_log_only(self):
        self.cfg.write_text(self.cfg.read_text() + "\nproxy_pass http://backend;\naccess_log off;")
        t = self.report()
        self.assertTrue(t["proxy_hint"])
        self.assertEqual(t["requests"], 1)

    def test_inline_location_exclusion(self):
        main = self.cfg.read_text()
        for block in ("location = /skip { access_log off; return 204; }",
                      "location /static/ {access_log off;}", "location / {return 404; access_log off;}"):
            self.cfg.write_text(main + "\n" + block)
            self.assertEqual(self.report()["requests"], 1)
        self.cfg.write_text("location / { access_log off; }")
        self.assertEqual(self.report()["state"], "disabled")
        for extra in ("access_log /www/wwwlogs/extra.log;", "access_log off; access_log /tmp/test;",
                      "access_log off; } access_log /tmp/b; #", "access_log off; include more;"):
            self.cfg.write_text(main + "\nlocation / { " + extra + " }")
            self.assertEqual(self.report()["state"], "unsupported")

    def test_config_filters(self):
        for directive in ("access_log /tmp/a.example.log;", "access_log /www/wwwlogs/../x;",
                          "access_log /www/wwwlogs/a.example.log custom;",
                          "access_log /www/wwwlogs/a.example.log;\naccess_log /www/wwwlogs/b;"):
            self.cfg.write_text(directive)
            self.assertEqual(self.report()["state"], "unsupported")
        self.cfg.write_text("access_log off;")
        self.assertEqual(self.report()["state"], "disabled")

    def test_links_and_special_files(self):
        other = self.base / "other"
        self.path.rename(other)
        for factory in (lambda: self.path.symlink_to(other), lambda: os.link(other, self.path),
                        lambda: os.mkfifo(self.path)):
            factory()
            self.assertEqual(self.report()["state"], "unavailable")
            self.path.unlink()
        rt.LOGS.rmdir()
        rt.LOGS.symlink_to(self.base)
        self.assertEqual(self.report()["state"], "unavailable")

    def test_apache_and_ols(self):
        self.config("a.example", 'CustomLog "/www/wwwlogs/a.example-access_log" combined', "apache")
        self.assertEqual(rt.source("a.example", "apache")[0], "a.example-access_log")
        self.config("a.example", 'CustomLog "|processor" combined', "apache")
        self.assertIsNone(rt.source("a.example", "apache")[0])
        cfg = self.config("a.example", "accesslog /www/wwwlogs/$VH_NAME_ols.access_log {\n"
                          "useServer 0\nlogFormat " + rt.OLS + "\n}", "openlitespeed/detail")
        self.assertEqual(rt.source("a.example", "openlitespeed")[0], "a.example_ols.access_log")
        self.assertEqual(rt.record(b"'192.0.2.3, 192.0.2.4 " + line().strip() + b"'", True),
                         (NOW-20, 200, 23))
        cfg.write_text(cfg.read_text().replace("useServer 0", "useServer 1"))
        self.assertIsNone(rt.source("a.example", "openlitespeed")[0])

    def test_rotation_during_read(self):
        original = rt.snapshot
        def swap(path, *args, **kwargs):
            if path.name.endswith(".1"):
                self.path.rename(path)
                self.path.write_bytes(line())
            return original(path, *args, **kwargs)
        with patch.object(rt, "snapshot", side_effect=swap):
            self.assertEqual(self.report()["state"], "unavailable")

    def test_bad_timestamp_size_and_prefix(self):
        for raw in (line("31/Feb/2027:00:00:00 +0000"), line(size=-4),
                    line("01/Jan/2027:00:00:00 +2460"), b"z"*9000, b"header " + line()):
            with self.assertRaises(ValueError):
                rt.record(raw.strip(), False)

    def test_standard_wp_routes_only(self):
        targets = (b"/xmlrpc.php", b"/wp-cron.php", b"/wp-json/private", b"/wp-json",
                   b"/wp-admin/admin-ajax.php", b"/wp-jsonish", b"/?url=/xmlrpc.php")
        self.path.write_bytes(b"".join(line().replace(b"/secret", path) for path in targets))
        report = self.report()
        self.assertEqual(report["wp_routes"], {"WordPress REST":2, "WordPress AJAX":1,
                                               "XML-RPC":1, "WordPress cron":1})
        self.assertNotIn("private", str(report))


    def test_runs_preserve_multiplicity_across_rotation(self):
        xml = line(code=502).replace(b"/secret", b"/xmlrpc.php")
        bad = b"unrecognized\n"
        self.path.write_bytes(xml*7 + bad*4 + line(code=499)*3 + xml*2)
        Path(str(self.path)+".1").write_bytes(xml*3 + bad*2)
        buckets = {}
        result = rt.sample(self.path.name,"nginx",NOW,buckets)
        self.assertEqual(result["statuses"],{502:12,499:3})
        self.assertEqual(result["status_minutes"],[[NOW-20,502,12]])
        self.assertEqual(result["wp_routes"],{"XML-RPC":12})
        self.assertEqual(result["skipped"],6)
        self.assertEqual(result["peak"],15)
        self.assertEqual(result["body_bytes"],345)
        self.assertEqual(buckets,{NOW//60:[15,12,3,0]})

    def test_dashboard_groups_and_escaped_fields(self):
        paths = (b"/wp-cron.php",b"/wp-admin/admin-ajax.php",b"/wp-json/test",b"/wp-json",
                 b"/xmlrpc.php",b"/file.js",b"/",b"/wp-login.php")
        lines = [line().replace(b"/secret",p) for p in paths]
        escaped = lines[0].replace(b'fixture',br'quoted\"bot')
        self.path.write_bytes(b"".join(lines)+escaped*2)
        result = self.report()
        self.assertEqual(result["requests"],10)
        self.assertEqual(result["wp_routes"],{"WordPress cron":3,"WordPress AJAX":1,
                                              "WordPress REST":2,"XML-RPC":1})
        self.assertEqual(rt.record(lines[5].strip(),False,True)[3],"Static assets")
        self.assertTrue(rt.record(escaped.strip(),False,True)[4])

    def test_literal_target_and_paired_quotes(self):
        for backend,directive,suffix in [("nginx","access_log",".log"),("apache","CustomLog","-access_log")]:
            for target,valid in [('a.example',True),('aXexample',False),('a.example.extra',False)]:
                for left,right in [('"','"'),('',''),('"',''),('','"')]:
                    text=f"{directive} {left}/www/wwwlogs/{target}{suffix}{right} combined"
                    self.config("a.example",text+(";" if backend=="nginx" else ""),backend)
                    self.assertEqual(rt.source("a.example",backend)[1]=="candidate",valid and left==right)
