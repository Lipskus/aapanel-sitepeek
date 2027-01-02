#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
set -eu
case "${1:-}" in
  install|update) exit 0 ;;
  uninstall) ;;
  *) echo "Expected install, update or uninstall" >&2; exit 2 ;;
esac

# aaPanel owns plugin removal and ignores the hook status. Only clean its exact
# SitePeek icon copy. Never follow links, recurse, or accept a path argument.
exec /www/server/panel/pyenv/bin/python -IB - <<'PY'
import hashlib
import os
import stat

name = "ico-sitepeek.png"
expected = "bed4068145a3937660d973c512aa3ababd71a9d53bb7270a963e272f652ed189"
flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
folder = os.open("/", flags)
try:
    for part in ("www", "server", "panel", "BTPanel", "static", "img", "soft_ico"):
        child = os.open(part, flags, dir_fd=folder)
        os.close(folder)
        folder = child
    directory = os.fstat(folder)
    if directory.st_uid != 0 or directory.st_mode & 0o022:
        raise ValueError()
    original = os.stat(name, dir_fd=folder, follow_symlinks=False)
    if (not stat.S_ISREG(original.st_mode) or original.st_nlink != 1
            or original.st_uid != 0 or original.st_mode & 0o022 or original.st_size > 65536):
        raise ValueError()
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=folder)
    with os.fdopen(fd, "rb") as icon:
        if not os.path.samestat(original, os.fstat(fd)):
            raise ValueError()
        if hashlib.sha256(icon.read(65537)).hexdigest() != expected:
            raise ValueError()
        current = os.stat(name, dir_fd=folder, follow_symlinks=False)
        if not os.path.samestat(original, current) or current.st_ctime_ns != original.st_ctime_ns:
            raise ValueError()
        os.unlink(name, dir_fd=folder)
except FileNotFoundError:
    pass
except (OSError, ValueError):
    raise SystemExit("SitePeek icon not verified. Nothing removed by the hook.")
finally:
    os.close(folder)
PY
