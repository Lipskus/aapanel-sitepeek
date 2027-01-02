"""Offline gate for the frozen candidate. No import or extraction of ZIP code."""
import hashlib
import json
from pathlib import Path
import re
import stat
import sys
import zipfile

PIN = "0f33baf3eab9a180642d3218cb45d025c9b1ab586244766a2136e6af0e15627a"
FILES = {"info.json", "install.sh", "sitepeek_main.py", "runtime.py", "icon.png", "index.html"}


def require(condition, label):
    if not condition:
        raise ValueError(label)


def audit(package):
    require(package.stat().st_size == 166075, "archive length")
    with package.open("rb") as stream:
        digest = hashlib.sha256(stream.read()).hexdigest()
        with zipfile.ZipFile(stream) as archive:
            require(sorted(archive.namelist()) == sorted("sitepeek/" + n for n in FILES), "member list")
            contents = {}
            for entry in archive.infolist():
                name = entry.filename.split("/")[1]
                mode = entry.external_attr >> 16
                require(stat.S_ISREG(mode) and stat.S_IMODE(mode) ==
                        (0o755 if name == "install.sh" else 0o644), "file mode")
                require(entry.compress_type == zipfile.ZIP_STORED and 0 < entry.file_size <= 131072,
                        "storage or size")
                contents[name] = archive.read(entry)
    meta = json.loads(contents.pop("info.json"))
    require(meta["name"] == "sitepeek" and meta["versions"] == "0.9.3" and meta["tip"] == "lib", "identity")
    hashes = {k: hashlib.sha256(v).hexdigest() for k, v in contents.items()}
    require(meta["files"] == hashes and meta["runtime_sha256"] == hashes["runtime.py"], "manifest")
    html = contents["index.html"].decode()
    require(set(re.findall(r'/plugin[?]action=[a-zA-Z_=&]+', html)) ==
            {"/plugin?action=a&name=sitepeek&s=get_info", "/plugin?action=unInstall"}, "host actions")
    require(html.count("fetch(") == 2 and html.count('redirect:"error"') == 2
            and html.count('mode:"same-origin"') == 2, "transport markers")
    for name in ("runtime.py", "sitepeek_main.py", "index.html", "install.sh"):
        require(b"SPDX-License-Identifier: MPL-2.0" in contents[name][:256], "source notice")
    require(hashlib.sha256(contents["icon.png"]).hexdigest() ==
            "bed4068145a3937660d973c512aa3ababd71a9d53bb7270a963e272f652ed189", "DevKit icon")
    require(digest == PIN, "release digest")
    print("Verified", digest, "six files, modes, manifest and host action markers")


if __name__ == "__main__":
    audit(Path(sys.argv[1]))
