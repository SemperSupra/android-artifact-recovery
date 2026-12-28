"""U1 O0 training: keep original observations and separately test bounded caller templates."""
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile

study = runpy.run_path(str(Path(__file__).with_name("caller_optimization.py")))
width = study["width"]
require, digest = study["require"], study["digest"]
SRC = study["SRC"].with_name("caller-o0")
PATHS = (*study["PATHS"], "path_e")
INPUTS = study["INPUTS"]


def after_call(abi, lines):
    refs = [i for i, line in enumerate(lines) if line.startswith("R_")]
    if len(refs) != 1 or refs[0] == 0:
        return []
    i = refs[0]
    target = {"arm64-v8a": ("bl ", "R_AARCH64_CALL26 record_offset"),
              "x86_64": ("callq ", "R_X86_64_PLT32 record_offset-0x4")}
    if abi not in target:
        return []
    opcode, relocation = target[abi]
    if not lines[i-1].startswith(opcode) or lines[i] != relocation:
        return []
    return lines[i+1:]


def classify(abi, lines):
    tail = after_call(abi, lines)
    if not tail:
        return "UNKNOWN"
    if abi == "x86_64":
        end = ["addq $0x10, %rsp", "popq %rbp", "retq"]
        mask = "movzwl %ax, %eax"
        store = r"movw %ax, (-0x[2468ace]\(%rbp\))"
        reload = "movswl {}, %eax"
        if tail[-1] in ("nopw %cs:(%rax,%rax)", "nopl (%rax)", "nopl (%rax,%rax)"):
            tail = tail[:-1]
    else:
        end = ["ldp x29, x30, [sp, #0x10]", "add sp, sp, #0x20", "ret"]
        mask = "and w0, w0, #0xffff"
        store = r"sturh w0, (\[x29, #-0x[2468ace]\])"
        reload = "ldursh w0, {}"
    if tail == [mask, *end]:
        return "ZERO16"
    if len(tail) == len(end) + 2 and tail[2:] == end:
        saved = re.fullmatch(store, tail[0])
        if saved and tail[1] == reload.format(saved[1]):
            return "SIGN16"
    return "UNKNOWN"


def same_slot(abi, lines):
    tail = after_call(abi, lines)
    if abi == "x86_64":
        # The volatile load may be distinct from its sign extension.
        first = "movw %ax, -0xa(%rbp)"
        if "movl %esi, -0x8(%rbp)" not in lines or tail[:3] != [first, "movl -0x8(%rbp), %eax", first]:
            return False
        return tail[3:] in (["movswl -0xa(%rbp), %eax", "addq $0x10, %rsp", "popq %rbp", "retq"],
                            ["movw -0xa(%rbp), %ax", "cwtl", "addq $0x10, %rsp", "popq %rbp", "retq"])
    return (abi == "arm64-v8a" and "str w1, [sp, #0x8]" in lines and
            tail == ["strh w0, [sp, #0x6]", "ldr w8, [sp, #0x8]", "strh w8, [sp, #0x6]",
                     "ldrsh w0, [sp, #0x6]", "ldp x29, x30, [sp, #0x10]", "add sp, sp, #0x20", "ret"])


def numeric(rows):
    if len(rows) != len(INPUTS) or any(len(row) != 7 or type(row[-1]) is not int for row in rows):
        return "UNKNOWN"
    baseline = study["numeric"]([row[:-1] for row in rows])
    if baseline != "MATCH":
        return baseline
    return "MATCH" if all(row[-1] == row[-2] for row in rows) else "DIFFERENT"


def trial(mode, abi, root):
    report, flags, arch, machine, helper, obj = width["build"](
        abi, root, source=SRC / "contrast.cpp", paths=PATHS, optimization="-O0")
    require(report["helper"] == study["HELPERS"][abi], "helper drift")
    blocks = report["blocks"]
    report["o0"] = {name: classify(abi, lines) for name, lines in blocks.items()}
    report["overwrite"] = same_slot(abi, blocks["path_e"])
    print(blocks, report["uses"], report["o0"], report["overwrite"])
    if mode == "freeze":
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            print("report=" + json.dumps(report, sort_keys=True), file=out)
        return
    require(mode == "compare" and report == json.loads(os.environ["FROZEN"]), "rebuild mismatch")
    binary, tls = width["link"](root, flags, machine, helper, obj, SRC / "driver.cpp")
    emulator = Path(shutil.which("qemu-" + arch) or "")
    text = "".join(f"{i} {n}\n" for i, n in INPUTS)
    raw = subprocess.check_output([emulator, binary], input=text, text=True, timeout=30)
    rows = [list(map(int, row.split())) for row in raw.splitlines()]
    crossed = [row[:-1] + [rows[k ^ 1][-1]] for k, row in enumerate(rows)] if len(rows) == len(INPUTS) else []
    results = {"native": numeric(rows), "crossed": numeric(crossed), "missing": numeric(rows[:-1])}
    report.update(binary=digest(binary), tls=tls, emulator=digest(emulator), rows=rows, results=results)
    Path("o0.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    require(results == {"native": "MATCH", "crossed": "DIFFERENT", "missing": "UNKNOWN"}, "controls")
    require(report["overwrite"], "same-slot overwrite unconfirmed")
    require(report["uses"] == dict.fromkeys(PATHS, "UNKNOWN"), "baseline drift")
    require(report["o0"] == dict(path_a="SIGN16", path_b="ZERO16", path_c="UNKNOWN",
                                 path_d="UNKNOWN", path_e="UNKNOWN"), "unexpected attribution")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        trial(sys.argv[1], sys.argv[2], Path(work))
