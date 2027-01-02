import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from plugin.sitepeek import runtime as rt

NOW = 1798761620  # 2027-01-01 00:00:20 UTC
LAST = NOW // 60


def site(name="Site 7", state="observed"):
    return {"site": name, "traffic": {"state": state, "requests": int(state == "observed")}}


def report(points, state="observed"):
    return rt.incident_report([site(state=state)], {"Site 7": points}, NOW)


def baseline(count):
    return {minute: [count, 0, 0, 0] for minute in range(LAST-5, LAST)}


class Incidents(unittest.TestCase):
    def test_quiet_is_different_from_unknown(self):
        missing = report({}, "unavailable")
        quiet = report(baseline(2))
        self.assertEqual((missing["total"], quiet["total"]), (0, 0))
        self.assertEqual((missing["observed_site_minutes"], quiet["observed_site_minutes"]), (0, 5))

    def test_burst_median_and_both_thresholds(self):
        points = baseline(10)
        points[LAST-2][0] = 900
        points[LAST] = [30, 0, 0, 0]
        event, = report(points)["events"]
        self.assertEqual(event["minutes"][0]["baseline"], 10)
        self.assertEqual(event["minutes"][0]["signals"], ["burst"])
        self.assertFalse(report({**baseline(11), LAST: [30, 0, 0, 0]})["events"])
        self.assertFalse(report({**baseline(1), LAST: [29, 0, 0, 0]})["events"])

    def test_incomplete_baseline_suppressed(self):
        points = {**baseline(3), LAST: [99, 0, 0, 0]}
        self.assertEqual(report(points, "partial")["total"], 0)
        del points[LAST-3]
        self.assertEqual(report(points)["comparable_minutes"], 0)
        points[LAST-3] = [0, 0, 0, 1]
        self.assertEqual(report(points)["total"], 0)

    def test_signal_floors_and_gaps(self):
        points = {LAST-4: [7, 2, 4, 2], LAST-3: [4, 3, 0, 0],
                  LAST-2: [8, 3, 5, 3], LAST: [0, 0, 0, 3]}
        latest, first = report(points, "partial")["events"]
        self.assertEqual(first["http"], "partial")
        self.assertEqual(len(first["minutes"]), 2)
        self.assertEqual(first["minutes"][1]["signals"], ["5xx", "499", "slow"])
        self.assertIsNone(latest["minutes"][0]["requests"])
        self.assertEqual(latest["minutes"][0]["signals"], ["slow"])

    def test_cross_site_requires_same_flagged_minute(self):
        failed = [3, 3, 0, 0]
        data = {"a": {LAST-2: failed, LAST-1: failed}, "b": {LAST-1: failed},
                "c": {LAST: failed}, "d": {LAST-1: [1, 0, 0, 0]}}
        result = rt.incident_report([site(k) for k in data], data, NOW)
        c, a, b = result["events"]
        self.assertEqual(c["other_count"], 0)
        self.assertEqual(a["other_sites"], ["b"])
        self.assertEqual(b["other_sites"], ["a"])
        self.assertEqual([m["other_count"] for m in a["minutes"]], [0, 1])

    def test_result_limit_preserves_overlap(self):
        data = {str(i): {LAST-j: [3, 3, 0, 0] for j in range(0, 60, 2)} for i in range(12)}
        result = rt.incident_report([site(k) for k in data], data, NOW)
        self.assertEqual((result["total"], len(result["events"])), (360, 50))
        self.assertEqual(result["events"][-1]["other_count"], 11)
        self.assertEqual(len(result["events"][-1]["other_sites"]), 8)

    def test_access_log_window_and_redaction(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(rt, "LOGS", Path(tmp)):
            def line(when):
                return (f'192.0.2.1 - - [{when}] "GET /private HTTP/1.1" 502 5 "-" "secret"\n') * 3
            Path(tmp, "a.log").write_text("".join(line(s) for s in (
                "31/Dec/2026:23:00:59 +0000", "01/Jan/2027:04:31:00 +0530",
                "01/Jan/2027:00:00:20 +0000", "01/Jan/2027:00:00:21 +0000")))
            points = {}
            rt.sample("a.log", "nginx", NOW, points)
            self.assertEqual(points, {LAST-59: [3, 3, 0, 0], LAST: [3, 3, 0, 0]})
            result = report(points)
            self.assertEqual(result["start"], (LAST-59)*60)
            self.assertEqual(result["through"], NOW)
            self.assertEqual(result["total"], 2)
            self.assertFalse(any(s in json.dumps(result) for s in ("private", "192.0.", "secret")))

    def test_dst_and_invalid_times(self):
        try:
            with patch.dict(os.environ, TZ="EST5EDT,M3.2.0,M11.1.0"):
                time.tzset()
                for stamp in (b"07-Nov-2027 01:15:00", b"14-Mar-2027 02:10:00",
                              b"30-Feb-2027 13:20:00", b"00-Foo-0000 00:00:00"):
                    self.assertIsNone(rt.trace_epoch(stamp))
                self.assertEqual(rt.trace_epoch(b"31-Dec-2026 19:00:20"), NOW)
        finally:
            time.tzset()

    def test_only_timed_attributed_slow_traces(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(rt, "PHP_HOME", Path(tmp)):
            conf = Path(tmp, "84/etc/php-fpm.conf")
            conf.parent.mkdir(parents=True)
            log = Path(tmp, "84/var/log/slow.log")
            log.parent.mkdir(parents=True)
            conf.write_text(f"[www]\nslowlog = {log}\n")
            entries = [(NOW, "/web/a")]*3 + [(NOW+1, "/web/a"), (NOW-3600, "/web/a"),
                                             (NOW, "/other")]
            log.write_text("".join(
                f"[{time.strftime('%d-%b-%Y %H:%M:%S', time.localtime(ts))}] [pool www] pid 1\n"
                f"script_filename = {root}/index.php\n" for ts, root in entries) +
                "[31-Feb-2027 13:00:00] [pool www] pid 7\nscript_filename = /web/a/x.php\n")
            row = dict(site(), root="distinct", binding="distinct", stack="nginx")
            timeline = {}
            pool, = rt.php_evidence([(7, "a", "/web/a", "1")], [row], timeline, NOW)
            self.assertEqual((pool["traces"], pool["untimed"], pool["unmatched"]), (7, 1, 1))
            self.assertEqual(row["php"]["traces"], 6)
            self.assertEqual(timeline, {"Site 7": {LAST: [0, 0, 0, 3]}})
            self.assertEqual(report(timeline["Site 7"])["total"], 1)

    def test_preset_boundaries_and_default(self):
        self.assertEqual(rt.THRESHOLDS,(3,5,3))
        for limits in rt.PRESETS.values():
            with patch.object(rt, "THRESHOLDS", limits):
                low = [x-1 for x in limits]
                self.assertEqual(report({LAST:[30,*low]})["total"],0)
                hit = report({LAST:[30,*limits]})["events"][0]["minutes"][0]
                self.assertEqual(hit["signals"],["5xx","499","slow"])

    def test_burst_independent_of_preset(self):
        points = baseline(10)
        points[LAST] = [30,0,0,0]
        for limits in rt.PRESETS.values():
            with patch.object(rt, "THRESHOLDS", limits):
                hit = report(points)["events"][0]["minutes"][0]
                self.assertEqual(hit["signals"],["burst"])

    def test_history_matches_dashboard_thresholds(self):
        for limits in rt.PRESETS.values():
            with patch.object(rt, "THRESHOLDS", limits):
                period=rt.Period(LAST-60,60)
                for code, threshold in ((503,limits[0]),(499,limits[1])):
                    for _ in range(threshold-1):
                        period.add(LAST-1,code,0,"Other",False)
                self.assertEqual(period.summary()["episodes"],{})
                for code in (503,499):
                    period.add(LAST-1,code,0,"Other",False)
                self.assertEqual(period.summary()["episodes"],{"499":1,"5xx":1})
