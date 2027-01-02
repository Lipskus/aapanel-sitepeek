"""Bounds and privacy contracts for the native interface."""
import json
from unittest import TestCase
from unittest.mock import patch

from plugin.sitepeek import runtime as rt


class Native(TestCase):
    def test_minute_edges_and_sparse_gaps(self):
        points = {k: [k, 0, 0, 0] for k in (100, 101, 159, 160, 161)}
        data = rt.chart_data([{"site": "Site 7"}, {"site": "Site 8"}],
                             {"Site 7": points, "unowned": points}, 160)
        self.assertEqual(list(data), ["Site 7", "Site 8"])
        self.assertEqual([x[0] for x in data["Site 7"]], [6060, 9540, 9600])
        self.assertEqual(data["Site 8"], [])

    def test_short_cpu_interval_is_unknown(self):
        with patch.object(rt, 'cpu_ticks', return_value=(8, 3)):
            self.assertNotIn('cpu', rt.host_sample((3, 1)))
        with patch.object(rt, 'cpu_ticks', return_value=(104, 51)):
            self.assertEqual(rt.host_sample((4, 1))["cpu"], 50)

    def test_no_proc_fallback(self):
        with patch("builtins.open", side_effect=PermissionError("private")), \
                patch.object(rt.os, "getloadavg", side_effect=OSError("private")):
            self.assertEqual(rt.host_sample(None), {})

    def test_aggregate_fields_only(self):
        sample = rt.host_sample(rt.cpu_ticks())
        self.assertLessEqual(set(sample), {"cpu","cores","load","available_mib"})
        self.assertNotIn("/proc", json.dumps(sample))


class BlackAppearance(TestCase):
    def test_native_styles_include_the_approved_dark_rules_once(self):
        from pathlib import Path
        root = Path(__file__).resolve().parents[1]
        html = (root / "plugin/sitepeek/index.html").read_text()
        expected = (root / "tests/black.css").read_text().split("\n", 1)[1]
        markup = json.loads(html.split("root.innerHTML=", 1)[1].splitlines()[0].rstrip(";"))
        self.assertEqual(markup.count(expected), 1)
        self.assertIn(expected + "</style>", markup)
        self.assertTrue(all(line.startswith(".app.dark") for line in expected.splitlines() if "{" in line))
