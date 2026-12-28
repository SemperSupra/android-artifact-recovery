"""Trusted launcher for the frozen O0 training reader, separate from scoring."""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
READER = HERE / "reader.py"
PIN = "437d5c6a9d0be528f9f2cbe012b9a04f8bf128c0a6bfbfbbf5cd92d80a10d2cb"
IMAGE = "python@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2"
PATHS = ("path_a", "path_b", "path_c", "path_d", "path_e")
PROBE = """
import hashlib, json, os, pathlib, sys
p = pathlib.Path
marker = sys.argv[1]
print(json.dumps(dict(reader=hashlib.sha256(p('/reader.py').read_bytes()).hexdigest(),
                      uid=os.getuid(), readonly=bool(os.statvfs('/').f_flag & os.ST_RDONLY),
                      workspace=p(marker).exists(), host_env='U1_MARKER' in os.environ,
                      interfaces=sorted(x.name for x in p('/sys/class/net').iterdir()))))
"""


def require(ok, label):
    if not ok:
        raise ValueError(label)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def sanitize(lines):
    block = [re.sub(r"^(callq|bl) 0x[0-9a-f]+ <path_[a-e]\+0x[0-9a-f]+>$", r"\1 target", line)
             for line in lines]
    require(1 <= len(block) <= 64 and
            all(re.fullmatch(r"[a-zA-Z0-9_ ,.%$#()\[\]+!-]{1,120}", s) or s == "nopw %cs:(%rax,%rax)" for s in block),
            "listing format")
    require(not any("path_" in line or "<" in line or ">" in line for line in block), "identity")
    require(sum(s in ("callq target", "bl target") for s in block) == 1, "call")
    return block


def docker(*args):
    return subprocess.check_output(["docker", *args], input=b"", timeout=60).decode().strip()


def launch(payload, marker=None):
    command = ["-c", PROBE, str(marker)] if marker else ["/reader.py"]
    cid = docker("create", "-i", "--network=none", "--read-only", "--cap-drop=ALL",
                 "--security-opt=no-new-privileges", "--user=65534:65534", "--pids-limit=16",
                 "--memory=128m", "--mount", f"type=bind,source={READER},target=/reader.py,readonly",
                 "--entrypoint=python3", IMAGE, "-I", "-B", "-S", *command)
    try:
        info = json.loads(docker("inspect", cid))[0]
        host = info["HostConfig"]
        mounts = info["Mounts"]
        require(host["NetworkMode"] == "none" and host["ReadonlyRootfs"] and not host["Privileged"]
                and host["CapDrop"] == ["ALL"] and info["Config"]["User"] == "65534:65534"
                and len(mounts) == 1 and mounts[0]["Source"] == str(READER)
                and mounts[0]["Destination"] == "/reader.py" and not mounts[0]["RW"], "container")
        answer = subprocess.check_output(["docker", "start", "-ai", cid], input=payload, timeout=60)
        require(docker("inspect", "-f", "{{.State.ExitCode}}", cid) == "0", "container exit")
        return answer
    finally:
        docker("rm", "-f", cid)


def label(raw):
    require(raw in (b"SIGN16\n", b"ZERO16\n", b"UNKNOWN\n"), "response")
    return raw[:-1].decode("ascii")


def classify(abi, lines):
    return label(launch(encode([abi, lines]).encode()))


def produce(abi):
    require(digest(READER.read_bytes()) == PIN, "reader drift")
    study = runpy.run_path(str(HERE.parent / "caller_o0.py"))
    with tempfile.TemporaryDirectory() as work:
        source = study["width"]["build"](abi, Path(work), source=study["SRC"] / "contrast.cpp",
                                         paths=PATHS, optimization="-O0")[0]
        marker = Path(work) / "host-marker"
        marker.write_text("test")
        os.environ["U1_MARKER"] = "test"
        probe = json.loads(launch(b"", marker))
        require(probe == dict(reader=PIN, uid=65534, readonly=True, workspace=False,
                              host_env=False, interfaces=["lo"]), "isolation probe")
    report = {key: source[key] for key in ("run", "revision", "abi", "compiler", "reader", "callers", "helper")}
    blocks = {key: sanitize(source["blocks"][key]) for key in PATHS}
    first = {k: classify(abi, blocks[k]) for k in PATHS}
    reverse = {k: classify(abi, blocks[k]) for k in reversed(PATHS)}
    removed = {k: classify(abi, [line for line in blocks[k] if not line.startswith("R_")]) for k in PATHS}
    report.update(image=IMAGE, probe=probe, blocks=blocks, first=first, reverse=reverse, removed=removed)
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        print("report=" + encode(report), file=out)
        print("digest=" + digest(encode(report).encode()), file=out)


if __name__ == "__main__":
    produce(sys.argv[1])
