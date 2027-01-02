"""Minute status attribution and pool evidence boundaries."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from plugin.sitepeek import runtime as rt


class Diagnostics(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.logs = Path(tmp.name)
        self.enterContext(patch.object(rt, "LOGS", self.logs))
        self.now = 1798761620
        self.last = self.now - 20

    def write(self, codes, stamp="01/Jan/2027:00:00:00 +0000", suffix=""):
        (self.logs / ("d.log"+suffix)).write_text("".join(
            f'192.0.2.9 - - [{stamp}] "GET /hidden?secret HTTP/1.1" {code} 5 "-" "agent"\n'
            for code in codes))

    def test_exact_status_and_aggregate(self):
        self.write([499,500,502,502,503,504,505,200])
        series = {}
        out = rt.sample("d.log","nginx",self.now,series)
        self.assertEqual(out["status_minutes"], [[self.last,k,n] for k,n in
                                                [(500,1),(502,2),(503,1),(504,1)]])
        self.assertEqual(series[self.last//60], [8,6,1,0])
        self.assertNotIn("hidden",json.dumps(out))

    def test_rotation_and_offset(self):
        self.write([503])
        self.write([503,503], "01/Jan/2027:00:59:33 +0100", ".1")
        self.assertEqual(rt.sample("d.log","apache",self.now)["status_minutes"],
                         [[self.last-60,503,2],[self.last,503,1]])

    def test_future_and_expired(self):
        self.write([500], "01/Jan/2027:00:00:21 +0000")
        self.write([504], "31/Dec/2026:23:00:59 +0000", ".1")
        self.assertNotIn("status_minutes",rt.sample("d.log","nginx",self.now))

    def test_no_site_carryover(self):
        self.write([502])
        rt.sample("d.log","nginx",self.now)
        self.write([200])
        self.assertNotIn("status_minutes",rt.sample("d.log","nginx",self.now))

    def test_pool_conditions(self):
        for active,idle,queue,expected in [(3,0,1,"saturated"),(3,0,0,"busy"),
                                           (3,1,0,"available"),(3,1,1,"queued"),
                                           (0,0,0,"unknown")]:
            stats = {"active processes":active,"idle processes":idle,
                     "listen queue":queue,"max children reached":100}
            self.assertEqual(rt.pressure_sample(stats),expected)
        self.assertEqual(rt.pressure_sample(None),"unknown")
