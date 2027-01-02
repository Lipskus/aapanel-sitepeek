"""Temporary fixtures only. No panel or system paths are modified."""
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from plugin.sitepeek import sitepeek_main as adapter


class Recovery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        src = Path(adapter.__file__).parent
        self.plugin = self.root / "sitepeek"
        self.plugin.mkdir(mode=0o700)
        self.icons = self.root / "www/server/panel/BTPanel/static/img/soft_ico"
        self.icons.mkdir(parents=True, mode=0o700)
        self.icon = self.icons / "ico-sitepeek.png"
        self.info = json.loads((src / "info.json").read_bytes())
        for name in [*self.info["files"], "info.json"]:
            data = (base64.b64decode((src / "icon.png.b64").read_bytes())
                    if name == "icon.png" else (src / name).read_bytes())
            (self.plugin / name).write_bytes(data)
        self.icon.write_bytes((self.plugin / "icon.png").read_bytes())
        script = (src / "install.sh").read_text()
        body = script.split("<<'PY'\n")[1].split("\nPY")[0]
        self.assertEqual(body.count('os.open("/", flags)'), 1)
        self.body = body.replace('os.open("/", flags)', 'os.open(".", flags)').replace(
            "st_uid != 0", "st_uid != os.getuid()")

    def ready(self):
        original = Path.lstat

        def owned(path):
            values = list(original(path))
            values[4] = 0  # Simulate root-owned lab files on an unprivileged runner.
            return os.stat_result(values)

        with patch.object(Path, "lstat", owned):
            return adapter._removal_ready(self.plugin, self.icons, self.info)

    def hook(self, success):
        result = subprocess.run([sys.executable, "-IB", "-"], cwd=self.root,
                                input=self.body, text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0 if success else 1, result.stderr)

    def test_exact_icon_only_and_repeat(self):
        other = self.icons / "other.png"
        other.write_bytes(self.icon.read_bytes())
        self.assertTrue(self.ready())
        self.hook(True)
        self.assertFalse(self.icon.exists())
        self.assertTrue(self.ready())
        self.hook(True)
        self.assertTrue(other.is_file())
        self.assertTrue((self.plugin / "icon.png").is_file())

    def test_modified_icon(self):
        self.icon.write_bytes(b"custom")
        self.assertFalse(self.ready())
        self.hook(False)
        self.assertEqual(self.icon.read_bytes(), b"custom")

    def test_linked_icon(self):
        link = self.root / "saved"
        link.hardlink_to(self.icon)
        self.hook(False)
        self.assertTrue(self.icon.exists())
        self.icon.unlink()
        self.icon.symlink_to(link)
        self.assertFalse(self.ready())
        self.hook(False)
        self.assertTrue(self.icon.is_symlink())
        self.assertTrue(link.exists())

    def test_unsafe_icon_directory(self):
        self.icons.chmod(0o777)
        self.assertFalse(self.ready())
        self.hook(False)
        self.assertTrue(self.icon.exists())

    def test_cache_and_extra_files(self):
        cache = self.plugin / "__pycache__"
        cache.mkdir()
        (cache / "sitepeek_main.cpython-312.pyc").touch()
        self.assertTrue(self.ready())
        (cache / "notes").touch()
        self.assertFalse(self.ready())

    def test_modified_component_and_incomplete_manifest(self):
        (self.plugin / "install.sh").write_bytes(b"changed")
        self.assertFalse(self.ready())
        del self.info["files"]["install.sh"]
        self.assertFalse(self.ready())
