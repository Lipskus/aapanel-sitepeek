import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from plugin.sitepeek import runtime as rt


NOW = 1798761620
HEADER = b"# User@Host: db_hidden[db_hidden] @ localhost [192.0.2.19]\n"
METRICS = (b"# Query_time: 3.125001  Lock_time: 0.000002 Rows_sent: 2  Rows_examined: 18\n")


def record(epoch=NOW):
    return (HEADER + b"# Thread_id: 723  Schema: private_db\n" + METRICS +
            b"# Rows_affected: 1\nuse private_db;\nSET timestamp=" + str(epoch).encode() +
            b";\nSELECT 'password=PRIVATE_MARKER', 'secret_path';\n")


class Inspectors(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "mysql-slow.log"
        self.enterContext(patch.object(rt, "DATABASE_LOG", self.path))
        self.a = dict(site="Site 1", stack="nginx", root="distinct", binding="distinct")
        self.b = dict(site="Site 2", stack="apache", root="distinct", binding="distinct")
        self.resolve = rt.owner_index([(1, "a", "/web/a"), (2, "b", "/web/b")], [self.a, self.b])

    def labels(self, *paths, script="index.php"):
        frames = [f"[0xabcdef] render() {path}:8".encode() for path in paths]
        return rt.wp_labels("/web/a/" + script, frames, self.a, "/web/a", self.resolve)

    def test_dedupe_allowlist_and_cross_owner(self):
        plugin = "/web/a/wp-content/plugins/woocommerce/a.php"
        labels = self.labels(plugin, plugin, "/web/a/wp-content/themes/Avada/b.php",
                             "/web/b/wp-content/plugins/wordpress-seo/c.php",
                             "/web/a/wp-content/plugins/password_token/d.php",
                             "/web/a/wp-content/plugins/hidden_private/secret.php",
                             "/web/a/wp-includes/load.php", script="xmlrpc.php")
        self.assertEqual(labels, {"Plugin · WooCommerce", "Theme · Avada",
                                  "Plugin · Other", "WordPress core", "XML-RPC"})

    def test_untrusted_and_unrelated_frames(self):
        self.assertFalse(self.labels("/web/a/../b/wp-content/themes/astra/x.php",
                                     "/web/abc/wp-content/themes/astra/x.php",
                                     "/web/a/wp-content/plugins/private/x.txt",
                                     "/web/a/custom/wp-includes/a.php"))
        self.assertEqual(self.labels("/web/a/wp-content/mu-plugins/a.php",
                                     script="wp-admin/admin-ajax.php"),
                         {"Must-use plugins", "Admin AJAX"})

    def test_database_time_units_privacy(self):
        self.path.write_bytes(record() + record(NOW-20) + record(NOW+1) + record(NOW-3600))
        minutes = {}
        data = rt.database_evidence(NOW, minutes)
        self.assertEqual(data, dict(state="observed", records=2, total_us=6250002, max_us=3125001,
                                    lock_us=4, rows_examined=36, rows_sent=4, rejected=0))
        self.assertEqual(minutes, {NOW//60: [2, 3125001]})
        for token in ("SELECT", "db_hidden", "192.0.", "private", "password", "PRIVATE_MARKER"):
            self.assertNotIn(token, json.dumps([data, minutes]))

    def test_malformed_missing_and_truncated(self):
        self.assertEqual(rt.database_evidence(NOW, {}), {"state": "unavailable", "reason": "missing"})
        self.path.write_bytes(HEADER + METRICS + b"SELECT 1;\nSET timestamp=1798761620;\n" +
                              record().replace(b"3.125001", b"Infinity") + HEADER + METRICS)
        result = rt.database_evidence(NOW, {})
        self.assertEqual((result["records"], result["rejected"], result["state"]), (0, 3, "partial"))
        self.path.write_bytes(record()*3)
        with patch.object(rt, "TAIL", len(record())+7):
            data = rt.database_evidence(NOW, {})
            self.assertEqual((data["records"], data["state"]), (1, "partial"))

    def test_links_empty_and_old(self):
        target = self.path.with_suffix(".other")
        target.write_bytes(record())
        self.path.symlink_to(target)
        self.assertEqual(rt.database_evidence(NOW, {})["state"], "unavailable")
        self.path.unlink()
        for raw in (b"", record(NOW-4000)):
            self.path.write_bytes(raw)
            self.assertEqual(rt.database_evidence(NOW, {})["state"], "no observations")

    def test_context_preserves_ownership_and_signal_count(self):
        minute = NOW // 60
        events = [dict(site=site, minutes=[{"utc": minute * 60}, {"utc": (minute-1)*60}])
                  for site in ("Site 1", "Site 2")]
        rt.attach_context(events, {("Site 1", minute): {"Login": 2},
                                   ("Site 2", minute-2): {"Cron": 3}}, {minute: [1, 5000000]})
        self.assertEqual(events[0]["wordpress"], [{"label": "Login", "traces": 2}])
        self.assertNotIn("wordpress", events[1])
        for event in events:
            self.assertEqual(event["minutes"][0]["database"], {"records": 1, "max_us": 5000000})
            self.assertNotIn("database", event["minutes"][1])
        self.assertEqual(len(events), 2)

    def test_opt_in_guards(self):
        with patch.object(rt, "registry", return_value=([], [])), \
                patch.object(rt, "database_evidence", side_effect=AssertionError), \
                patch.object(rt, "php_evidence", side_effect=AssertionError), \
                patch.object(rt, "OBSERVE_WP", True):
            result = rt.get_info()["data"]
            self.assertIsNone(result["database"])
            self.assertIsNone(result["pools"])

    def test_database_can_run_alone(self):
        self.path.write_bytes(record())
        with patch.object(rt, "registry", return_value=([], [])), \
                patch.object(rt.time, "time", return_value=NOW), \
                patch.object(rt, "OBSERVE_DATABASE", True), \
                patch.object(rt, "status_read", side_effect=AssertionError):
            result = rt.get_info()["data"]
            self.assertEqual(result["database"]["records"], 1)
            self.assertEqual(result["incidents"]["total"], 0)
            self.assertIsNone(result["pools"])

    def test_sql_history_without_php(self):
        self.path.write_bytes(record() + record(NOW-60) + record(NOW-60))
        d = rt.sql_summary(NOW, {}, {}, None)
        self.assertEqual([x["records"] for x in d["minutes"]], [1, 2])
        self.assertTrue(all("php" not in x for x in d["minutes"]))
        self.assertNotIn("PRIVATE_MARKER", json.dumps(d))
        for key, total in (("total_us","total_us"), ("lock_us","lock_us"),
                           ("examined","rows_examined"), ("sent","rows_sent")):
            self.assertEqual(sum(m[key] for m in d["minutes"]), d[total])

    def test_sql_history_counts_same_minute_once(self):
        self.path.write_bytes(record()*2 + record(NOW-120))
        m = NOW//60
        timeline = {"Site 1": {m: [0,0,0,2]}, "Site 2": {m: [0,0,0,1], m-1: [0,0,0,5]}}
        d = rt.sql_summary(NOW, {}, timeline, [{"slowlog":"partial"}])
        self.assertEqual([x["php"] for x in d["minutes"]], [3,0])
        self.assertNotIn("Site", str(d))
        self.assertNotIn("php",rt.sql_summary(NOW,{},timeline,[{"slowlog":"unavailable"}])["minutes"][0])
