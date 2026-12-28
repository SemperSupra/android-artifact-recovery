"""Compile the U1 helper twice and require exact object identity before runtime comparison."""
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "goldens/decompiled-offset"
u = runpy.run_path(str(ROOT / "tools/unsigned_training.py"))
ndk, require, digest = u["ndk"], u["require"], u["digest"]


def compile_object(abi, obj):
    arch, machine = ndk["TARGETS"][abi]
    root = Path(os.environ["ANDROID_HOME"]) / "ndk" / ndk["VERSION"]
    require("Pkg.Revision = " + ndk["VERSION"] in (root / "source.properties").read_text().splitlines(),
            "NDK version")
    cc = root / "toolchains/llvm/prebuilt/linux-x86_64/bin/clang++"
    flags = [cc, "--target=" + arch + "-linux-android26", "-std=c++17", "-O2"]
    subprocess.run([*flags, "-c", SRC / "helper.cpp", "-o", obj], check=True, timeout=60)
    return flags, arch, machine


def project(abi, tmp):
    obj = tmp / "helper.o"
    compile_object(abi, obj)
    result = subprocess.run([os.environ["HEADLESS"], tmp, "offset", "-import", obj,
                             "-scriptPath", ROOT / "tools/offset", "-postScript", "OffsetEvidence.java",
                             "-deleteProject"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=180)
    lines = re.findall(r"OFFSET_RAW=([A-Za-z0-9+/]+=*)", result.stdout)
    if result.returncode or len(lines) != 1:
        print(result.stdout[-3500:])
        raise RuntimeError("expected one raw observation")
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        print("raw=" + lines[0], file=out)
        print("object=" + digest(obj), file=out)


def judge(candidate, rows):
    if set(candidate) == {"abstain"} and candidate["abstain"]:
        return "UNKNOWN"
    require(set(candidate) == {"ir"}, "candidate")
    try:
        predictions = [u["evaluate"](candidate["ir"], x) for x in u["values"]]
    except ValueError:
        return "UNKNOWN"
    return u["compare"](rows, predictions)


def compare(abi, tmp):
    obj = tmp / "helper.o"
    flags, arch, machine = compile_object(abi, obj)
    require(digest(obj) == os.environ["OBJECT"], "object mismatch")
    frozen = json.loads(os.environ["FROZEN"])
    require(frozen["raw"] == os.environ["RAW"], "pseudocode mismatch")
    extra = []
    if machine == 183:
        layout = tmp / "layout.o"
        subprocess.run([*flags, "-fno-emulated-tls", "-x", "c++", "-c", "-", "-o", layout],
                       input=ndk["ARM_LAYOUT"].encode(), check=True, timeout=45)
        extra = [layout, "-Wl,-u,aar_tls_alignment"]
    binary = tmp / "probe"
    subprocess.run([*flags, "-static", SRC / "driver.cpp", obj, *extra, "-o", binary],
                   check=True, timeout=90)
    tls = ndk["elf_check"](binary.read_bytes(), machine)
    emulator = Path(shutil.which("qemu-" + arch) or "")
    values = u["values"]
    raw = subprocess.check_output([emulator, binary], input="".join(f"{n}\n" for n in values),
                                  text=True, timeout=20)
    rows = [int(n) for n in raw.splitlines()]
    reference = [(12*n + 40) % 65536 for n in values]
    controls = {"native": u["compare"](rows, reference),
                "missing": u["compare"](rows[:-1], reference),
                "stride": u["compare"](rows, [(16*n + 40) % 65536 for n in values])}
    candidates = frozen["candidates"]
    require(set(candidates) == {"inferred", "supplied", "unsigned_literals"}, "profiles")
    verdicts = {k: judge(v, rows) for k, v in candidates.items()}
    report = {**ndk["identity"](), "abi": abi, "object": digest(obj), "binary": digest(binary),
              "compiler": digest(flags[0]), "emulator": digest(emulator), "tls": tls,
              "helper": digest(SRC / "helper.cpp"), "driver": digest(SRC / "driver.cpp"),
              "frozen": frozen, "values": values, "rows": rows, "controls": controls, "verdicts": verdicts}
    Path("offset.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(abi, verdicts)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
        print(abi, verdicts, file=out)
    require(controls == {"native": "MATCH", "missing": "UNKNOWN", "stride": "DIFFERENT"}, "controls")
    require("DIFFERENT" not in verdicts.values(), "semantic disagreement")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        {"project": project, "compare": compare}[sys.argv[1]](sys.argv[2], Path(work))
