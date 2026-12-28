"""Evaluate the disclosed U1 expression separately from the pinned parser."""
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

ndk = runpy.run_path(str(Path(__file__).with_name("ndk_payload.py")))
require = ndk["require"]
digest = ndk["digest"]
fixture = Path(__file__).resolve().parents[1] / "goldens/unsigned-training"
values = [0, 1, 2, 5457, 5458, 5459, 65535, 65536, 357913941, 357913942,
          2147483647, 2147483648, 4294967294, 4294967295]


def evaluate(node, x, depth=0):
    require(type(node) is dict and depth < 8, "node")
    if set(node) == {"input"} and node["input"] == "param_1":
        return x
    if set(node) == {"constant"}:
        n = node["constant"]
        require(type(n) is int and 0 <= n < 2**32, "constant")
        return n
    require(set(node) == {"op", "args"} and type(node["args"]) is list and len(node["args"]) == 2,
            "binary expression")
    a, b = [evaluate(k, x, depth + 1) for k in node["args"]]
    require(node["op"] in ("add", "mul", "and"), "operator")
    return {"add": a+b, "mul": a*b, "and": a & b}[node["op"]] % 2**32


def compare(rows, expected):
    if type(rows) is not list or len(rows) != len(values) or any(type(n) is not int for n in rows):
        return "UNKNOWN"
    return "MATCH" if rows == expected else "DIFFERENT"


def trial(abi, candidate):
    require(candidate["input"] == digest(fixture / "input.txt"), "parser input")
    expected = [evaluate(candidate["ir"], x) for x in values]
    arch, machine = ndk["TARGETS"][abi]
    root = Path(os.environ["ANDROID_HOME"]) / "ndk" / ndk["VERSION"]
    require("Pkg.Revision = " + ndk["VERSION"] in (root / "source.properties").read_text().splitlines(),
            "NDK version")
    cc = root / "toolchains/llvm/prebuilt/linux-x86_64/bin/clang++"
    emulator = Path(shutil.which("qemu-" + arch) or "")
    target = arch + "-linux-android26"
    source = fixture / "offset.cpp"
    report = {**ndk["identity"](), "abi": abi, "target": target, "candidate": candidate,
              "ndk": ndk["VERSION"], "source": digest(source), "compiler": digest(cc),
              "qemu": digest(emulator), "values": values, "trials": {}}
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "offset"
        flags = [cc, "--target=" + target, "-std=c++17"]
        extra = []
        if machine == 183:
            obj = Path(tmp) / "layout.o"
            subprocess.run([*flags, "-fno-emulated-tls", "-x", "c++", "-c", "-", "-o", obj],
                           input=ndk["ARM_LAYOUT"].encode(), check=True, timeout=45)
            extra = [obj, "-Wl,-u,aar_tls_alignment"]
        for opt in ("-O0", "-O2"):
            subprocess.run([*flags, "-static", opt, source, *extra, "-o", binary], check=True, timeout=90)
            tls = ndk["elf_check"](binary.read_bytes(), machine)
            data = "".join(f"{n}\n" for n in values)
            raw = subprocess.check_output([emulator, binary], input=data, text=True, timeout=20)
            rows = [int(n) for n in raw.splitlines()]
            controls = {"native": compare(rows, expected),
                        "wrong_stride": compare(rows, [(x*16+40) % 65536 for x in values]),
                        "incomplete": compare(rows[:-1], expected)}
            require(controls == {"native": "MATCH", "wrong_stride": "DIFFERENT",
                                 "incomplete": "UNKNOWN"}, "unexpected comparison")
            report["trials"][opt] = {"binary": digest(binary), "tls": tls, "rows": rows, "results": controls}
    return report


if __name__ == "__main__":
    result = trial(sys.argv[1], json.loads(os.environ["CANDIDATE"]))
    Path("training.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
