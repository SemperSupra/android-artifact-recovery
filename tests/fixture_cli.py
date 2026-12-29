"""Temporary stand-ins for fixed test commands. Only synthetic arguments."""
import os
from pathlib import Path
import stat
import sys


def make_cli(path: Path, source: str) -> Path:
    if os.name == "nt":
        path.with_suffix(".py").write_bytes(source.encode("utf-8"))
        launcher = path.with_suffix(".cmd")
        launcher.write_text(f'@"{sys.executable}" -I -B "%~dpn0.py" %*\n', encoding="utf-8")
        return launcher
    path.write_bytes(("#!/usr/bin/env python3\n" + source).encode("utf-8"))
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path
