import unittest

from discovery import discover, VERSION


def run(*items):
    return discover(list(items), admin=True, build=VERSION)["sites"]


NG = dict(server="Nginx", snippet="access_log /www/wwwlogs/a.log;",
          php="PHP-FPM", full_status=True)
AP = dict(server="Apache", snippet='CustomLog "/www/wwwlogs/b-access_log" combined',
          php="PHP-FPM")
OLS = dict(server="OpenLiteSpeed", php="LSAPI", snippet="""accesslog /www/wwwlogs/c_ols.access_log {
 useServer 0
 logFormat '%{X-Forwarded-For}i %h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i"'
}""")


class DiscoveryTests(unittest.TestCase):
    def test_three_stacks(self):
        rows = run(NG, AP, OLS)
        self.assertEqual([r["traffic"] for r in rows], ["Candidate"] * 3)
        self.assertEqual([r["fpm"] for r in rows],
                         ["Pool only", "Unavailable", "Not applicable"])
        self.assertNotIn("/www", str(rows))

    def test_shared(self):
        other = dict(AP, snippet='CustomLog "/www/wwwlogs/a.log" combined')
        self.assertEqual([r["traffic"] for r in run(NG, other)], ["Shared"] * 2)

    def test_disabled(self):
        row = run(dict(NG, snippet="access_log off;", php="Static"))[0]
        self.assertEqual((row["traffic"], row["fpm"]), ("Unavailable", "Not applicable"))

    def test_proxy(self):
        self.assertEqual(run(dict(NG, php="Proxy"))[0]["fpm"], "Not applicable")

    def test_format(self):
        bad = dict(OLS, snippet=OLS["snippet"].replace("%h", "%a"))
        self.assertEqual(run(bad)[0]["traffic"], "Unsupported")

    def test_unknown_owner(self):
        for directive in ('CustomLog "|secret" combined', 'CustomLog "/tmp/x" combined',
                          'CustomLog "/www/wwwlogs/.." combined'):
            rows = run(NG, dict(AP, snippet=directive))
            self.assertEqual(rows[1]["traffic"], "Unsupported")
            self.assertEqual(rows[0]["traffic"], "Ownership unverified")
            self.assertNotIn("secret", str(rows))

    def test_multiple(self):
        self.assertEqual(run(dict(NG, snippet=NG["snippet"]+"\n"+NG["snippet"]))[0]
                         ["traffic"], "Ambiguous")

    def test_gates(self):
        for admin in (None, False, 1, "true"):
            self.assertEqual(discover(None, admin=admin, build="old"), {"error": "Access denied"})
        self.assertEqual(discover(None, admin=True, build="old"), {"error": "Reload SitePeek"})

    def test_invalid(self):
        for value in (None, [None], [NG]*501):
            self.assertEqual(discover(value, admin=True, build=VERSION),
                             {"error": "Invalid inventory"})
        self.assertEqual(run(), [])

    def test_bounds_and_unknown(self):
        for item in (dict(NG, snippet="x"*4097), dict(NG, server="custom")):
            self.assertEqual(run(item)[0]["traffic"], "Unsupported")

    def test_no_inferred_runtime(self):
        row = run(dict(OLS, php=None, full_status=True))[0]
        self.assertEqual((row["runtime"], row["fpm"]), ("Unknown", "Unavailable"))
