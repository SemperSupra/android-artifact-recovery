"""U1 training: distinguish extensions of helper output from unrelated replacements."""
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

width = runpy.run_path(str(Path(__file__).with_name("caller_width.py")))
require, digest = width["require"], width["digest"]
SRC = width["SRC"].with_name("caller-optimization")
PATHS = (*width["PATHS"], "path_d")
OPTS = ("-O0", "-O1", "-O2", "-Oz")
HELPERS = {"x86_64": "7f4463d5368ecb7db255350611552ab3fa495b9c199ff1f864e331f3ca0341ee",
           "arm64-v8a": "2a5d157aa38054e40991742a0fc4566beaecf79368ab393795238815c8e53958"}
VALUES = width["base"]["u"]["values"] + [2727, 2728]
INPUTS = [(i, n) for i in VALUES for n in (7, 32775)]


def evidence(abi, opt, tmp):
    record, *build = width["build"](abi, tmp, source=SRC / "contrast.cpp", paths=PATHS, optimization=opt)
    require(record["helper"] == HELPERS[abi], "helper object drift")
    record["optimization"] = opt
    return record, build


def numeric(rows):
    if len(rows) != len(INPUTS):
        return "UNKNOWN"
    for row, pair in zip(rows, INPUTS):
        if len(row) != 6 or tuple(row[:2]) != pair or any(type(n) is not int for n in row):
            return "UNKNOWN"
        i, n = pair
        offset = (i * 12 + 40) % 65536
        signed = offset if offset < 32768 else offset - 65536
        if row[2:] != [signed, offset, offset, n if n < 32768 else n - 65536]:
            return "DIFFERENT"
    return "MATCH"


def coverage(record):
    uses = record["uses"]
    require(set(uses) == set(PATHS), "caller coverage")
    for path in PATHS:
        relocations = [line for line in record["blocks"][path] if line.startswith("R_") and
                       line.split()[-1] in ("record_offset", "record_offset-0x4")]
        require(len(relocations) == 1, "expected one helper reference")
    require(uses["path_c"] == uses["path_d"] == "UNKNOWN", "false attribution")
    require(uses["path_a"] in ("UNKNOWN", "SIGN16") and uses["path_b"] in ("UNKNOWN", "ZERO16"),
            "wrong extension")
    count = sum(uses[p] != "UNKNOWN" for p in ("path_a", "path_b"))
    require(count == 2 or record["optimization"] != "-O2", "baseline regression")
    return count


def observe(record, build, tmp):
    flags, arch, machine, helper, obj = build
    binary, tls = width["link"](tmp, flags, machine, helper, obj, SRC / "driver.cpp")
    emulator = Path(shutil.which("qemu-" + arch) or "")
    text = "".join(f"{i} {n}\n" for i, n in INPUTS)
    raw = subprocess.check_output([emulator, binary], input=text, text=True, timeout=30)
    rows = [list(map(int, row.split())) for row in raw.splitlines()]
    crossed = [row[:-1] + [rows[k ^ 1][-1]] for k, row in enumerate(rows)] if len(rows) == len(INPUTS) else []
    results = {"native": numeric(rows), "missing": numeric(rows[:-1]), "crossed": numeric(crossed)}
    record.update(binary=digest(binary), emulator=digest(emulator), tls=tls, rows=rows, results=results)


def main(mode, abi):
    require(mode in ("freeze", "compare"), "mode")
    frozen = json.loads(os.environ["FROZEN"]) if mode == "compare" else None
    trials = {}
    for opt in OPTS:
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            report, build = evidence(abi, opt, root)
            if mode == "compare":
                require(frozen[opt] == report, "caller rebuild drift")
                observe(report, build, root)
            trials[opt] = report
            print(abi, opt, report["uses"])
    if mode == "freeze":
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            print("report=" + json.dumps(trials, sort_keys=True), file=out)
        return
    Path("optimization.json").write_text(json.dumps({**width["ndk"]["identity"](), "abi": abi,
                                                   "trials": trials}, indent=2, sort_keys=True) + "\n")
    for opt, report in trials.items():
        require(report["results"] == {"native": "MATCH", "missing": "UNKNOWN", "crossed": "DIFFERENT"},
                "unexpected native output")
        hits = coverage(report)
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
            print(f"{abi} {opt}: {hits}/2 extensions identified, both controls unknown, 32 rows matched.", file=out)


if __name__ == "__main__":
    main(*sys.argv[1:])
