#!/usr/bin/env python3
"""Compare the source-known Linux payload core under QEMU user mode."""
import argparse
import hashlib
import itertools
import json
import os
import pathlib
import platform
import shutil
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
GOLDEN = ROOT / "goldens/jni-native"
CPP = GOLDEN / "app/src/main/cpp"
DRIVER = GOLDEN / "host-test/observe_payload.cpp"
SOURCES = [DRIVER, CPP / "payload_stats.cpp", CPP / "payload_stats.h"]
VECTORS = {
    "empty": b"",
    "sample": bytes.fromhex("00 41 41 41 7f ff"),
    "contrast": bytes.fromhex("00 41 41 42 7f ff"),
    "ascii_edges": bytes([0, 31, 32, 126, 127, 128, 255]),
    "all_bytes": bytes(range(256)),
    "full_run": bytes(4096),
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def reference(payload):
    value = 14695981039346656037
    for byte in payload:
        value = ((value ^ byte) * 1099511628211) % (1 << 64)
    runs = (len(list(group)) for _, group in itertools.groupby(payload))
    return [value, len(payload), payload.count(0), sum(32 <= x <= 126 for x in payload),
            max(runs, default=0), len(set(payload))]


def classify(record, expected):
    if not record or record["exit"] != 0:
        return "UNKNOWN"
    fields = record["stdout"].split()
    if len(fields) != 6 or not all(f.isascii() and f.isdigit() and len(f) <= 20 for f in fields):
        return "UNKNOWN"
    return "MATCH" if list(map(int, fields)) == expected else "DIFFERENT"


def observe(command, payload):
    try:
        process = subprocess.run(command, input=payload, capture_output=True, timeout=10)
    except subprocess.TimeoutExpired:
        return {"exit": None, "stdout": "", "stderr": "timeout"}
    return {"exit": process.returncode, "stdout": process.stdout.decode("ascii", "replace"),
            "stderr": process.stderr.decode("ascii", "replace")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--native-arm", action="store_true", help="native AArch64 Linux and QEMU user mode")
    target.add_argument("--aarch64", action="store_true", help="cross-build and run only under qemu-aarch64")
    parser.add_argument("--sysroot", type=pathlib.Path, help="optional extracted AArch64 compiler sysroot")
    args = parser.parse_args()
    if args.sysroot and not args.aarch64:
        parser.error("--sysroot requires --aarch64")
    host = "aarch64" if args.native_arm else "x86_64"
    arch = "aarch64" if args.aarch64 else host
    qemu = shutil.which(f"qemu-{arch}-static") or shutil.which(f"qemu-{arch}")
    compiler = (shutil.which("aarch64-linux-gnu-g++") or shutil.which("aarch64-linux-gnu-g++-13")
                if args.aarch64 else shutil.which("g++"))
    if platform.system() != "Linux" or platform.machine() != host or not compiler or not qemu:
        parser.error(f"requires {host} Linux, {arch} g++ with static libraries and qemu-{arch} user mode")
    tools = {}
    for name, tool in (("qemu", qemu), ("compiler", compiler)):
        tools[name] = {
            "version": subprocess.check_output([tool, "--version"], text=True, timeout=10).splitlines()[0],
            "sha256": digest(pathlib.Path(tool).read_bytes()),
        }
    report = {
        "scope": f"Linux {arch} source-known C++ core only",
        "tools": tools,
        "host": platform.machine(), "target": arch,
        "revision": os.getenv("GITHUB_SHA"), "run": os.getenv("GITHUB_RUN_ID"),
        "sources": {src.relative_to(ROOT).as_posix(): digest(src.read_bytes()) for src in SOURCES},
        "vectors": {k: {"sha256": digest(v), "expected": reference(v)} for k, v in VECTORS.items()},
        "runs": [],
    }
    passed = True
    with tempfile.TemporaryDirectory() as tmp:
        binary = pathlib.Path(tmp) / "probe"
        for opt in ("-O0", "-O2"):
            flags = ["-std=c++17", "-static", "-Wall", "-Wextra", "-Werror", opt]
            sysroot = [f"--sysroot={args.sysroot}"] if args.sysroot else []
            subprocess.run([compiler, *sysroot, *flags, "-I", CPP, *SOURCES[:2], "-o", binary],
                           timeout=60, check=True)
            elf = binary.read_bytes()
            machine = int.from_bytes(elf[18:20], "little")
            if elf[:6] != b"\x7fELF\x02\x01" or machine != (183 if arch == "aarch64" else 62):
                raise SystemExit("unexpected ELF class, byte order or machine")
            binary_sha = digest(elf)
            commands = {"qemu-user": [qemu, binary]}
            if not args.aarch64:
                commands["host"] = [binary]
            for mode, command in commands.items():
                observations = {}
                for name, data in VECTORS.items():
                    result = observe(command, data)
                    result["verdict"] = classify(result, reference(data))
                    observations[name] = result
                    passed &= result["verdict"] == "MATCH"
                expected = reference(VECTORS["sample"])
                controls = {
                    "crossed": classify(observations["contrast"], expected),
                    "missing": classify(None, expected),
                    "empty_stdout": classify({"exit": 0, "stdout": ""}, expected),
                    "error_with_output": classify(dict(observations["sample"], exit=1), expected),
                }
                passed &= controls == {"crossed": "DIFFERENT", "missing": "UNKNOWN",
                                       "empty_stdout": "UNKNOWN", "error_with_output": "UNKNOWN"}
                report["runs"].append({"mode": mode, "machine": machine, "flags": flags, "binary_sha256": binary_sha,
                                       "observations": observations, "controls": controls})
    report["verdict"] = "PASS" if passed else "FAIL"
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(report["verdict"], report["scope"])
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
