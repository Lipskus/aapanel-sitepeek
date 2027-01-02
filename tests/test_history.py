"""Fixed-minute history checks. No application, panel or network required."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from plugin.sitepeek import runtime as rt

NOW = 1798761620
END = NOW - NOW % 60


def row(age, status=200, target="/", agent="browser"):
    stamp = time.strftime("%d/%b/%Y:%H:%M:%S +0000",time.gmtime(END-60*age))
    return (f'192.0.2.1 - - [{stamp}] "GET {target} HTTP/1.1" {status} 42 "-" "{agent}"\n').encode()


class History(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.enterContext(patch.object(rt, "LOGS", root))
        self.path = root/"a.log"
        self.old = root/"a.log.1"

    def read(self, span=60, stack="nginx"):
        return rt.history_read("a.log",stack,NOW,span)

    def test_adjacent_windows_and_incomplete_minute(self):
        for span in rt.HORIZONS.values():
            self.path.write_bytes(b"".join(row(i) for i in (-1,0,1,span,span+1,2*span,2*span+1)))
            result=self.read(span)
            a,b=result["current"],result["previous"]
            self.assertEqual((a["minutes"],b["minutes"]),(2,2))
            self.assertEqual((b["end"],a["end"]),(a["start"],END))
            self.assertEqual(len(a["trend"]),60)
            self.assertEqual(a["trend"][0],[1,0,0,1])
            self.assertIsNone(a["trend"][1])
            self.assertEqual(a["peak"],[END-span*60,1])

    def test_dense_and_sparse(self):
        self.path.write_bytes(b"".join(row(i) for i in range(1,121)))
        result=self.read()
        for key in ("current","previous"):
            self.assertEqual(result[key]["minutes"],60)
            self.assertEqual(result[key]["body_bytes"],2520)
        self.assertEqual(self.read(360)["previous"]["minutes"],0)
        self.assertIsNone(self.read(360)["previous"]["peak"])

    def test_incidents_are_runs_not_requests(self):
        self.path.write_bytes(row(1,503)*3+row(2,502)*4+row(4,504)*3+row(4,499)*5+row(5,499)*4)
        a=self.read()["current"]
        self.assertEqual(a["episodes"],{"5xx":2,"499":1})
        self.assertEqual(a["latest"][0]["count"],7)
        self.assertEqual(a["peak"],[END-240,8])

    def test_episode_list_is_bounded(self):
        self.path.write_bytes(b"".join(row(i,500)*3 for i in range(1,60,2)))
        a=self.read()["current"]
        self.assertEqual(len(a["latest"]),12)
        self.assertEqual(a["episodes"]["5xx"],30)

    def test_categories_do_not_copy_targets_or_agents(self):
        self.path.write_bytes(row(1,target="/wp-json/customer?private",agent="curl/sensitive")+
                              row(2,target="/wp-cron.php?key=private")+
                              row(3,target="/hidden?to=/wp-login.php")+
                              row(4,target="/wp-admin/admin-ajax.php")+
                              row(5,target="/xmlrpc.php",agent="Googlebot/2.1"))
        a=self.read()["current"]
        self.assertEqual(a["groups"],{"WordPress REST":1,"WordPress cron":1,"Other":1,
                                       "WordPress AJAX":1,"XML-RPC":1})
        self.assertEqual(a["hints"],2)
        for token in ("192.0","customer","hidden","private","sensitive","Googlebot","/wp-"):
            self.assertNotIn(token,json.dumps(a))

    def test_rotated_apache_and_forwarded_ols(self):
        self.path.write_bytes(row(1))
        self.old.write_bytes(row(61))
        self.assertEqual(self.read(stack="apache")["previous"]["requests"],1)
        self.old.unlink()
        self.path.write_bytes(b"203.0.113.8 "+row(2,target="/wp-login.php"))
        self.assertEqual(self.read(stack="openlitespeed")["current"]["groups"],{"WordPress login":1})

    def test_cut_boundaries_and_newest_records(self):
        self.path.write_bytes(row(5)+row(4)+row(2,503)+row(1,500)+b"unfinished")
        with patch.object(rt,"HISTORY_LINES",2):
            h=self.read()
            self.assertTrue(h["clipped"])
            self.assertEqual(h["current"]["errors"],2)
            self.assertEqual(h["current"]["requests"],2)
        with patch.object(rt,"HISTORY_BYTES",len(row(1,500))+14):
            self.assertEqual(self.read()["current"]["requests"],1)

    def test_malformed_and_unsafe_rotation(self):
        self.path.write_bytes(b"invalid\n"+row(1))
        self.assertEqual(self.read()["skipped"],1)
        self.assertEqual(self.read()["state"],"partial")
        self.old.symlink_to(self.path)
        with self.assertRaises((ValueError,OSError)):
            self.read()

    def test_reject_arbitrary_input_before_registry(self):
        with patch.object(rt,"registry",side_effect=AssertionError):
            for site,window in [("../a","1h"),("Site 0","1h"),("Site 1","60d"),(None,"1h")]:
                self.assertEqual(rt.get_history(site,window)["code"],"invalid_history")

    def test_shared_source_is_not_read(self):
        with patch.object(rt,"registry",return_value=([(1,"a","/web","1")],[])), \
             patch.object(rt,"log_sources",return_value=([("a.log","observed",set(),False)],{"a.log":2})), \
             patch.object(rt,"history_read",side_effect=AssertionError):
            self.assertEqual(rt.get_history("Site 1","7d")["history"]["state"],"shared")
            self.assertEqual(rt.get_history("Site 2","7d")["history"]["state"],"unavailable")
