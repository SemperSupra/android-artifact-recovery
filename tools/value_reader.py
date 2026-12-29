"""Fixed command contract for a single source-owned value class.

No entry point here. The caller supplies the qualified tools, freshly created
job directory and one fixed DEX. This module never executes generated classes.
"""
from pathlib import Path
import hashlib
import subprocess
import time

PACKAGE = Path("org/sempersupra/aar/value")
PINS = {"ddc": "81b912dcf355b3fb7c44fee8bf0510710a5dc0ce982f7abf28917bdfdf6a0f37",
        "jadx": "545ea2be9c242511bc145755cf4bda2485ade42966e096f8b4d3da2a230e8974"}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(name, tools, dex, dest):
    archive = tools / ("ddc" if name == "ddc" else "jadx.zip")
    require(sha(archive) == PINS[name], "reader digest")
    source = dest / "src"
    require(not source.exists() and not source.is_symlink(), "new directory")
    if name == "ddc":
        cmd = [tools / "ddc", "-t", "2", "-o", source, dex]
    else:
        cmd = [tools / "jadx/bin/jadx", "--no-res", "--no-imports", "--show-bad-code", "-d", source, dex]
        source /= "sources"
    identity = sha(dex)
    start = time.monotonic()
    process = subprocess.run(cmd, capture_output=True, timeout=90)
    require(sha(dex) == identity, "DEX changed")
    result = dict(exit=process.returncode, ms=round((time.monotonic() - start) * 1000),
                  dex=identity, binary=PINS[name], source=None)
    if process.returncode:
        return result, None
    target = source / PACKAGE / "Value.java"
    if not target.is_file():
        return result, None
    require(target.resolve() == target.absolute() and 0 < target.stat().st_size <= 65536, "source bounds")
    result["source"] = sha(target)
    return result, target
