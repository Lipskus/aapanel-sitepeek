# SPDX-License-Identifier: MPL-2.0
"""Read-only aaPanel adapter. Host modules are supplied by the panel."""
import hashlib
import json
import os
import re
import stat
from pathlib import Path

from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader


def _component(path, limit):
    # The panel owns the installation directory. Check the actual opened file.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                or info.st_mode & 0o022 or not 0 < info.st_size <= limit):
            raise ValueError()
        data = stream.read(limit + 1)
        after = os.fstat(fd)
        if (len(data) != info.st_size or after.st_size != info.st_size
                or after.st_ctime_ns != info.st_ctime_ns or after.st_mtime_ns != info.st_mtime_ns):
            raise ValueError()
        return data


def _removal_ready(folder, icons, info):
    """Read-only check. The host will delete the entire plugin directory."""
    expected = {"sitepeek_main.py", "index.html", "runtime.py", "install.sh", "icon.png"}
    if info.get("tip") != "lib" or set(info.get("files", {})) != expected:
        return False

    def trusted(path, kind):
        meta = path.lstat()
        return kind(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o022

    for directory in (folder, icons):
        if directory.resolve(strict=True) != directory or not trusted(directory, stat.S_ISDIR):
            return False
    for path in folder.iterdir():
        if path.name == "__pycache__":
            if not trusted(path, stat.S_ISDIR):
                return False
            for entry in path.iterdir():
                if (not re.fullmatch(r"sitepeek_main\.cpython-[0-9]{2,3}(?:\.opt-[12])?\.pyc", entry.name)
                        or not trusted(entry, stat.S_ISREG) or entry.lstat().st_nlink != 1):
                    return False
        elif path.name not in expected | {"info.json"} or not trusted(path, stat.S_ISREG):
            return False
    for name in expected:
        if hashlib.sha256(_component(folder / name, 131072)).hexdigest() != info["files"][name]:
            return False
    icon = icons / "ico-sitepeek.png"
    try:
        if not trusted(icon, stat.S_ISREG):
            return False
        return hashlib.sha256(_component(icon, 65536)).hexdigest() == info["files"]["icon.png"]
    except FileNotFoundError:
        return True


class _FreshSource(SourceFileLoader):
    def get_code(self, fullname):
        # Never reuse timestamp-based bytecode across same-size ZIP updates.
        source = _component(self.path, 131072)
        if hashlib.sha256(source).hexdigest() != self.expected:
            raise ValueError()
        return self.source_to_code(source, self.path)


class sitepeek_main:
    def get_info(self, args):
        from flask import request, session
        import public

        uid = session.get("uid")
        if (request.method != "POST" or session.get("login") is not True
                or session.get("tmp_login") or type(uid) not in (int, str) or str(uid) != "1"):
            return {"ok": False, "code": "denied"}
        token = request.headers.get("x-http-token")
        try:
            if not token or token != public.get_csrf_sess_html_token_value():
                return {"ok": False, "code": "denied"}
        except Exception:
            return {"ok": False, "code": "denied"}
        try:
            metadata = Path(__file__).with_name("info.json")
            info = json.loads(_component(metadata, 16384).decode("utf-8"))
            if not isinstance(info, dict) or info.get("name") != "sitepeek":
                raise ValueError()
            installed = info["versions"]
            if not isinstance(installed, str) or not re.fullmatch(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}", installed):
                raise ValueError()
        except (OSError, ValueError, KeyError, RecursionError):
            return {"ok": False, "code": "metadata"}
        path = Path(__file__).with_name("runtime.py")
        try:
            if path.is_symlink() or not path.is_file():
                raise ValueError()
            loader = _FreshSource("_sitepeek_runtime", str(path))
            loader.expected = info["runtime_sha256"]
            runtime = module_from_spec(spec_from_loader(loader.name, loader))
            loader.exec_module(runtime)
            if runtime.NAME != "sitepeek" or not isinstance(runtime.VERSION, str):
                raise ValueError()
            if runtime.VERSION != "0.9.3" or installed != runtime.VERSION or request.headers.get("X-DevKit-Version") != runtime.VERSION:
                return {"ok": False, "code": "version_mismatch",
                        "backend_version": runtime.VERSION, "installed_version": installed}
            if request.headers.get("X-SitePeek-Check") == "removal":
                root = Path("/www/server/panel")
                folder = root / "plugin/sitepeek"
                icons = root / "BTPanel/static/img/soft_ico"
                try:
                    ready = path.parent.resolve(strict=True) == folder and _removal_ready(folder, icons, info)
                except (OSError, ValueError, RuntimeError, TypeError, KeyError):
                    ready = False
                return {"ok": bool(ready), "code": "ready" if ready else "removal_blocked",
                        "backend_version": runtime.VERSION}
            preset = request.headers.get("X-SitePeek-Preset", "standard")
            if preset not in runtime.PRESETS:
                return {"ok": False, "code": "invalid_preset"}
            runtime.THRESHOLDS = runtime.PRESETS[preset]
            if request.headers.get("X-SitePeek-History") is not None:
                return runtime.get_history(request.headers.get("X-SitePeek-Site"),
                                           request.headers.get("X-SitePeek-History"))
            runtime.OBSERVE_PHP = request.headers.get("X-SitePeek-PHP") == "observe"
            runtime.OBSERVE_WP = request.headers.get("X-SitePeek-WP") == "observe"
            runtime.OBSERVE_DATABASE = request.headers.get("X-SitePeek-DB") == "observe"
            return runtime.get_info()
        except Exception:
            return {"ok": False, "code": "runtime_unavailable"}
