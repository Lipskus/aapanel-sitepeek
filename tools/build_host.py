"""Build from a trusted DevKit 0.2.0 checkout. Refuse to replace an existing ZIP."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

source = Path(__file__).resolve().parents[1] / "plugin" / "sitepeek"


def build(devkit, target):
    with tempfile.TemporaryDirectory() as directory:
        folder = Path(directory) / "sitepeek"
        folder.mkdir()
        for name in ("index.html", "info.json", "install.sh", "runtime.py", "sitepeek_main.py",
                     "icon.png.b64"):
            item = source / name
            if item.is_symlink() or not item.is_file():
                raise ValueError(name)
            content = item.read_bytes()
            if name.endswith(".b64"):
                name = "icon.png"
                content = base64.b64decode(b"".join(content.splitlines()), validate=True)
            (folder / name).write_bytes(content)
        meta = json.loads((folder / "info.json").read_text())
        if hashlib.sha256((folder / "runtime.py").read_bytes()).hexdigest() != meta["runtime_sha256"]:
            raise ValueError("Check runtime.py and update its reviewed hash in info.json")
        hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in folder.iterdir() if p.name != "info.json"}
        if hashes != meta.get("files"):
            raise ValueError("The reviewed component hashes do not match the candidate")
        kit = [sys.executable, "-IB", devkit / "kit.py"]
        subprocess.run([*kit, "build", folder, target], check=True)
        subprocess.run([*kit, "check", target], check=True)
        subprocess.run([sys.executable, "-IB", devkit / "audit.py", target, "sitepeek", "0.9.3"],
                       check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("devkit", type=Path)
    parser.add_argument("target", type=Path)
    args = parser.parse_args()
    build(args.devkit, args.target)
