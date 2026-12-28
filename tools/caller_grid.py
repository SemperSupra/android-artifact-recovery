"""Disclosed five-path comparison. Do not select a reader by build flags."""
import json
import os
import re
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

o0 = runpy.run_path(str(Path(__file__).with_name("caller_o0.py")))
study, width, require = o0["study"], o0["width"], o0["require"]
paths, src = o0["PATHS"], o0["SRC"]


def combine(left, right):
    allowed = {"SIGN16", "ZERO16", "UNKNOWN"}
    require(left in allowed and right in allowed, "invalid answer")
    votes = {left, right} - {"UNKNOWN"}
    require(len(votes) <= 1, "reader conflict")
    return next(iter(votes), "UNKNOWN")


def pair(abi, lines):
    return combine(width["classify"](abi, lines), o0["classify"](abi, lines))


def observe(record, build, root):
    flags, arch, machine, helper, obj = build
    binary, tls = width["link"](root, flags, machine, helper, obj, src / "driver.cpp")
    emulator = Path(shutil.which("qemu-" + arch) or "")
    text = "".join(f"{i} {n}\n" for i, n in o0["INPUTS"])
    raw = subprocess.check_output([emulator, binary], input=text, text=True, timeout=30)
    rows = [list(map(int, row.split())) for row in raw.splitlines()]
    numeric = o0["numeric"]
    crossed = [row[:-1] + [rows[k ^ 1][-1]] for k, row in enumerate(rows)] if numeric(rows) == "MATCH" else []
    record.update(binary=o0["digest"](binary), emulator=o0["digest"](emulator), tls=tls, rows=rows,
                  results=dict(native=numeric(rows), missing=numeric(rows[:-1]), crossed=numeric(crossed)))


def validate(record):
    require(record["results"] == dict(native="MATCH", missing="UNKNOWN", crossed="DIFFERENT"), "numeric")
    require(record["removed"] == dict.fromkeys(paths, "UNKNOWN"), "missing reference")
    for name in paths:
        refs = [s for s in record["blocks"][name] if s.startswith("R_")]
        require(len(refs) == 1 and refs[0].split()[-1] in ("record_offset", "record_offset-0x4"), "helper")
        label = combine(record["uses"][name], record["o0"][name])
        expected = {"path_a": "SIGN16", "path_b": "ZERO16"}.get(name, "UNKNOWN")
        require(label in ("UNKNOWN", expected), "wrong attribution")
    if record["optimization"] == "-O0":
        require(o0["same_slot"](record["abi"], record["blocks"]["path_e"]), "overwrite")


def alternate(record, build, opt):
    flags, _, _, _, obj = build
    ndk = Path(os.environ["ANDROID_HOME"]) / "ndk/26.3.11579264"
    require("Pkg.Revision = 26.3.11579264" in (ndk / "source.properties").read_text().splitlines(),
            "alternate NDK")
    cc = ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin/clang++"
    subprocess.run([cc, *flags[1:-1], opt, "-fno-lto", "-c", src / "contrast.cpp", "-o", obj],
                   check=True, timeout=60)
    reader = flags[0].with_name("llvm-objdump")
    text = subprocess.check_output([reader, "-dr", "--no-show-raw-insn", obj], text=True, timeout=20)
    blocks = width["split"](text, paths)
    record.update(compiler=o0["digest"](cc), callers=o0["digest"](obj), blocks=blocks,
                  uses={k: width["classify"](record["abi"], v) for k, v in blocks.items()})


def compare_compilers(left, right):
    require(left["compiler"] != right["compiler"], "same caller compiler")
    for field in ("abi", "optimization", "helper", "reader", "emulator", "rows", "tls"):
        require(left[field] == right[field], "compiler control: " + field)
    return sum(left["blocks"][p] != right["blocks"][p] for p in paths)


def normalized(lines):
    return tuple(re.sub(r"^(callq|jmp|bl|b) 0x[0-9a-f]+ <path_[a-e]\+0x[0-9a-f]+>$",
                        r"\1 target", line) for line in lines)


def compare_volatile(left, right):
    for field in ("run", "revision", "abi", "optimization", "helper", "compiler", "reader",
                  "emulator", "rows", "tls"):
        require(left[field] == right[field], "volatile control: " + field)
    require(left["callers"] != right["callers"], "unchanged caller object")
    for path in ("path_a", "path_b"):
        require(normalized(left["blocks"][path]) != normalized(right["blocks"][path]),
                "unchanged positive: " + path)


def main(mode, abi, variant="grid"):
    require(variant in ("grid", "alternate", "volatile"), "variant")
    require(mode in ("freeze", "compare"), "mode")
    frozen = json.loads(os.environ["FROZEN"]) if mode == "compare" else None
    trials = {}
    source = src.with_name("caller-volatile") if variant == "volatile" else src
    for opt in study["OPTS"]:
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            r, *build = width["build"](abi, root, source=source / "contrast.cpp", paths=paths, optimization=opt)
            require(r["helper"] == study["HELPERS"][abi], "helper drift")
            if variant == "alternate":
                alternate(r, build, opt)
            blocks = r["blocks"]
            r.update(optimization=opt, o0={k: o0["classify"](abi, v) for k, v in blocks.items()},
                     removed={k: pair(abi, [s for s in v if not s.startswith("R_")]) for k, v in blocks.items()})
            if mode == "compare":
                require(frozen[opt] == r, "rebuild mismatch")
                observe(r, build, root)
            trials[opt] = r
            print(abi, opt, r["uses"], r["o0"])
    if mode == "freeze":
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            print("report=" + json.dumps(trials, sort_keys=True), file=out)
        return
    Path(variant + ".json").write_text(json.dumps(trials, sort_keys=True, indent=2) + "\n")
    for r in trials.values():
        validate(r)
    if variant == "alternate":
        control = json.loads(Path("grid.json").read_bytes())
        changed = sum(compare_compilers(control[k], v) for k, v in trials.items())
        print(abi, changed, "of 20 listings changed")
    if variant == "volatile":
        control = json.loads(Path("grid.json").read_bytes())
        for k, v in trials.items():
            compare_volatile(control[k], v)
        for group in (paths[:2], paths[2:]):
            listings = {normalized(v["blocks"][p]) for v in trials.values() for p in group}
            print(abi, group, len(listings), "unique listings")
    count = sum(combine(r["uses"][k], r["o0"][k]) != "UNKNOWN" for r in trials.values() for k in paths)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
        print(f"{variant} {abi} recognized {count}/8 extensions across {len({r['callers'] for r in trials.values()})} "
              "distinct caller objects. All 12 controls abstained.", file=out)


if __name__ == "__main__":
    main(*sys.argv[1:])
