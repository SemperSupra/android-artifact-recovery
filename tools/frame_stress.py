"""Measure the unchanged U1 readers on disclosed frame and branch variations."""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
PINS = {
    "slot_flow": "3a9ee0c8ef8292d748753383788a60af8f905df49699f1cdb0d6316109b3e67e",
    "caller_width": "fb9baed539a6250ffdd3dbb84b84bef8de6b9f43357d94df388e741876432c07",
    "caller_o0": "f5c0387e8ad5195687a4903bca335ac17ae8dcb8332a21a9981e2b86bdc064d0",
}
for name, pin in PINS.items():
    raw = (ROOT / (name + ".py")).read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError("reader drift: " + name)

analyze = runpy.run_path(str(ROOT / "transfer_ir.py"))["analyze"]
grid = runpy.run_path(str(ROOT / "caller_grid.py"))
classify = runpy.run_path(str(ROOT / "slot_flow.py"))["classify"]
indexed = runpy.run_path(str(ROOT / "index_flow.py"))["classify"]
bounds = runpy.run_path(str(ROOT / "frame_bounds.py"))["classify"]
require, width, study = grid["require"], grid["width"], grid["study"]
paths, pairs = grid["paths"], study["INPUTS"]
SOURCES = {"stress": "contrast.cpp", "independent": "independent.cpp", "selection": "selection.cpp"}
digest = study["digest"]


def oracle(i, n):
    low = (12 * i + 40) % 65536
    signed = low if low < 32768 else low - 65536
    replacement = n if n < 32768 else n - 65536
    mixed = [signed, replacement] if n == 7 else [replacement, signed]
    return [i, n, signed, low, low, *mixed]


def numeric(rows):
    if len(rows) != len(pairs):
        return "UNKNOWN"
    for row, pair in zip(rows, pairs):
        if len(row) != 7 or any(type(x) is not int for x in row) or tuple(row[:2]) != pair:
            return "UNKNOWN"
    return "MATCH" if rows == [oracle(*pair) for pair in pairs] else "DIFFERENT"


def conditional(abi, lines):
    pattern = (r"(?:b\.[a-z]+|[ct]bn?z) " if abi == "arm64-v8a"
               else r"j(?!mp)[a-z]+ ")
    return sum(bool(re.match(pattern, s)) for s in lines)


def measure(abi, block):
    # The frozen O0 reader compares list slices with list templates.
    lines = list(grid["normalized"](block))
    refs = [s for s in lines if s.startswith("R_") and s.split()[-1] in ("record_offset", "record_offset-0x4")]
    require(len(refs) == 1, "expected one helper reference")
    removed = [s for s in lines if not s.startswith("R_")]
    return dict(ir=analyze(abi, lines), ir_removed=analyze(abi, removed)["label"],
                indexed=indexed(abi, lines), indexed_removed=indexed(abi, removed),
                bounds=bounds(abi, lines), bounds_removed=bounds(abi, removed),
                flow=classify(abi, lines), baseline=grid["pair"](abi, lines),
                removed=[classify(abi, removed), grid["pair"](abi, removed)],
                branches=conditional(abi, lines))


def observe(r, build, root):
    flags, arch, machine, helper, obj = build
    binary, tls = width["link"](root, flags, machine, helper, obj, grid["src"] / "driver.cpp")
    emulator = Path(shutil.which("qemu-" + arch) or "")
    text = "".join(f"{i} {n}\n" for i, n in pairs)
    output = subprocess.check_output([emulator, binary], input=text, text=True, timeout=30)
    rows = [list(map(int, line.split())) for line in output.splitlines()]
    flipped = [row[:-2] + row[-2:][::-1] for row in rows]
    r.update(binary=digest(binary), emulator=digest(emulator), tls=tls, rows=rows,
             results=dict(actual=numeric(rows), flipped=numeric(flipped), missing=numeric(rows[:-1])))


def validate(r):
    require(r["results"] == dict(actual="MATCH", flipped="DIFFERENT", missing="UNKNOWN"), "numeric")
    observations = r["observations"]
    if r["optimization"] == "-O0":
        require(any(observations[p]["branches"] for p in ("path_d", "path_e")), "branch absent")
    for p in paths:
        obs = observations[p]
        expected = {"path_a": "SIGN16", "path_b": "ZERO16"}.get(p, "UNKNOWN")
        ir = obs["ir"]
        require(ir["label"] in ("UNKNOWN", expected) and obs["ir_removed"] == "UNKNOWN", "IR attribution")
        if ir["label"] == "UNKNOWN":
            require(ir["stage"] in ("decode", "frame", "lift", "provenance", "interpret")
                    and ir["reason"] and ir["reason"] != "proven", "IR abstention")
        else:
            require(ir["stage"] == "accepted" and ir["reason"] == "proven", "IR acceptance")
        require(obs["removed"] == ["UNKNOWN", "UNKNOWN"], "missing references")
        require(obs["indexed_removed"] == "UNKNOWN", "indexed reference")
        require(obs["bounds_removed"] == "UNKNOWN", "frame reference")
        for key in ("flow", "baseline", "bounds", "indexed"):
            require(obs[key] in ("UNKNOWN", expected), "attribution: " + p)


def main(mode, abi, variant="stress"):
    source = ROOT.parent / "goldens/frame-stress" / SOURCES[variant]
    require(mode in ("freeze", "compare"), "mode")
    trials = {}
    frozen = json.loads(os.environ["FROZEN"]) if mode == "compare" else None
    for level in ("-O0", "-O2"):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            r, *build = width["build"](abi, root, source=source, paths=paths, optimization=level)
            require(r["helper"] == study["HELPERS"][abi], "helper drift")
            r.update(optimization=level, source=digest(source),
                     observations={p: measure(abi, r["blocks"][p]) for p in paths})
            if mode == "compare":
                require(frozen[level] == r, "rebuild drift")
                observe(r, build, root)
                if variant == "selection":
                    shutil.copyfile(build[-1], "selection" + level + ".o")
            trials[level] = r
            print(abi, level, r["observations"])
    if mode == "freeze":
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            print("report=" + json.dumps(trials, sort_keys=True), file=out)
        return
    Path(variant + ".json").write_text(json.dumps(trials, sort_keys=True, indent=2) + "\n")
    for r in trials.values():
        validate(r)
    if variant == "selection":
        require(trials["-O0"]["observations"]["path_d"]["branches"] > 0, "missing index branch")
    if variant != "stress":
        control = json.loads(Path("stress.json").read_bytes())
        for level, record in trials.items():
            first = control[level]
            for field in ("abi", "compiler", "reader", "emulator", "helper", "rows", "optimization", "tls"):
                require(record[field] == first[field], "paired control: " + field)
            require(record["source"] != first["source"], "duplicate source")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
        for group, positive in (("positives", True), ("controls", False)):
            results = [obs["ir"] for r in trials.values() for p, obs in r["observations"].items()
                       if (p in ("path_a", "path_b")) == positive]
            counts = Counter((ir["stage"], ir["reason"]) for ir in results)
            hits = counts["accepted", "proven"]
            print(f"{variant} {abi} IR {group} {hits} accepted, {len(results)-hits} abstained.", file=out)
            for (stage, reason), n in sorted(counts.items()):
                print(f"- {stage} / {reason} ({n})", file=out)
            print(file=out)
        for reader in ("baseline", "flow", "bounds", "indexed"):
            hits = sum(obs[reader] != "UNKNOWN" for r in trials.values() for obs in r["observations"].values())
            print(f"{variant} {abi} {reader} recognized {hits}/4, all six controls abstained.", file=out)


if __name__ == "__main__":
    main(*sys.argv[1:])
