"""Observe only the registered U1 caller templates in authored NDK objects."""
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile

base = runpy.run_path(str(Path(__file__).with_name("offset") / "trial.py"))
ndk, digest, require = base["ndk"], base["digest"], base["require"]
SRC = base["ROOT"] / "goldens/caller-width"
PATHS = ("path_a", "path_b", "path_c")


def classify(abi, lines):
    # llvm-objdump prints the relocation after its instruction. Only accept
    # a single return-register use in this small straight-line fixture.
    if abi == "x86_64":
        call = r"callq? .*"
        relocation = r"R_X86_64_PLT32 record_offset-0x4"
        # The implicit operands of cwtl (CWDE) are AX and EAX.
        moves = {"cwtl": "SIGN16", "movswl %ax, %eax": "SIGN16", "movzwl %ax, %eax": "ZERO16"}
        frame = {"popq %rcx", "popq %rbp"}
        ends = {"retq", "ret"}
    elif abi == "arm64-v8a":
        call = r"bl .*"
        relocation = r"R_AARCH64_CALL26 record_offset"
        moves = {"sxth w0, w0": "SIGN16", "and w0, w0, #0xffff": "ZERO16",
                 "uxth w0, w0": "ZERO16"}
        frame = {"ldp x29, x30, [sp], #0x10", "ldp x29, x30, [sp], #16",
                 "ldr x30, [sp], #0x10", "ldr x30, [sp], #16"}
        ends = {"ret"}
    else:
        return "UNKNOWN"
    sites = [i for i, line in enumerate(lines) if line.startswith("R_")]
    if len(sites) != 1:
        return "UNKNOWN"
    i = sites[0]
    if not i or not re.fullmatch(relocation, lines[i]) or not re.fullmatch(call, lines[i-1]):
        return "UNKNOWN"
    result = []
    for line in lines[i+1:]:
        if line in ends:
            return result[0] if len(result) == 1 else "UNKNOWN"
        if line in moves:
            result.append(moves[line])
        elif line not in frame:
            return "UNKNOWN"
    return "UNKNOWN"


def split(raw, paths=PATHS):
    blocks = {}
    current = None
    for line in raw.splitlines():
        label = re.fullmatch(r"\s*[0-9a-f]+ <([^>]+)>:", line)
        if label:
            current = label[1]
            require(current in paths and current not in blocks, "unexpected caller")
            blocks[current] = []
        elif current and line.strip():
            row = re.fullmatch(r"\s*[0-9a-f]+:\s+(.+)", line)
            require(row is not None, "unrecognized listing")
            blocks[current].append(" ".join(row[1].split()))
    require(set(blocks) == set(paths), "caller coverage")
    return blocks


def build(abi, root, *, source=SRC / "callers.cpp", paths=PATHS, optimization="-O2"):
    helper = root / "helper.o"
    flags, arch, machine = base["compile_object"](abi, helper)
    obj = root / "callers.o"
    require(flags[-1] == "-O2" and optimization in ("-O0", "-O1", "-O2", "-Oz"), "caller flags")
    subprocess.run([*flags[:-1], optimization, "-fno-lto", "-c", source, "-o", obj], check=True, timeout=60)
    reader = flags[0].with_name("llvm-objdump")
    listing = subprocess.check_output([reader, "-dr", "--no-show-raw-insn", obj], text=True, timeout=20)
    blocks = split(listing, paths)
    report = {**ndk["identity"](), "abi": abi, "compiler": digest(flags[0]), "reader": digest(reader),
              "helper": digest(helper), "callers": digest(obj), "blocks": blocks,
              "uses": {k: classify(abi, v) for k, v in blocks.items()}}
    return report, flags, arch, machine, helper, obj


def compare(rows, values, uses):
    if len(rows) != len(values) or any(len(row) != 4 or row[0] != i
                                       for i, row in zip(values, rows)):
        return "UNKNOWN"
    if (set(uses) != set(PATHS) or uses["path_c"] != "UNKNOWN" or
            {uses["path_a"], uses["path_b"]} != {"SIGN16", "ZERO16"}):
        return "UNKNOWN"
    for i, *outputs in rows:
        low = (i * 12 + 40) % 65536
        signed = low if low < 32768 else low - 65536
        # The forwarder's native value is checked against the original helper.
        expected = {"SIGN16": signed, "ZERO16": low, "UNKNOWN": low}
        if outputs != [expected[uses[k]] for k in PATHS]:
            return "DIFFERENT"
    return "MATCH"


def link(root, flags, machine, helper, obj, driver):
    extra = []
    if machine == 183:
        layout = root / "layout.o"
        subprocess.run([*flags, "-fno-emulated-tls", "-x", "c++", "-c", "-", "-o", layout],
                       input=ndk["ARM_LAYOUT"].encode(), check=True, timeout=45)
        extra = [layout, "-Wl,-u,aar_tls_alignment"]
    binary = root / "probe"
    subprocess.run([*flags, "-static", driver, helper, obj, *extra, "-o", binary],
                   check=True, timeout=90)
    tls = ndk["elf_check"](binary.read_bytes(), machine)
    return binary, tls


def run(abi, root):
    report, flags, arch, machine, helper, obj = build(abi, root)
    require(report == json.loads(os.environ["FROZEN"]), "rebuild or observation mismatch")
    binary, tls = link(root, flags, machine, helper, obj, SRC / "driver.cpp")
    emulator = Path(shutil.which("qemu-" + arch) or "")
    values = base["u"]["values"] + [2727, 2728]
    raw = subprocess.check_output([emulator, binary], input="".join(f"{n}\n" for n in values),
                                  text=True, timeout=20)
    rows = [list(map(int, row.split())) for row in raw.splitlines()]
    uses = report["uses"]
    swapped = {**uses, "path_a": uses["path_b"], "path_b": uses["path_a"]}
    results = {"actual": compare(rows, values, uses), "swapped": compare(rows, values, swapped),
               "missing": compare(rows[:-1], values, uses)}
    report.update(binary=digest(binary), emulator=digest(emulator), tls=tls, values=values,
                  rows=rows, results=results)
    Path("width.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(report["blocks"], uses, results)
    require(uses == {"path_a": "SIGN16", "path_b": "ZERO16", "path_c": "UNKNOWN"}, "caller evidence")
    require(results == {"actual": "MATCH", "swapped": "DIFFERENT", "missing": "UNKNOWN"}, "controls")
    require([i for i, a, b, c in rows if a != b] == [5457, 2728], "contrast indices")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        if sys.argv[1] == "freeze":
            frozen = build(sys.argv[2], Path(tmp))[0]
            print(frozen["blocks"], frozen["uses"])
            with open(os.environ["GITHUB_OUTPUT"], "a") as out:
                print("report=" + json.dumps(frozen, sort_keys=True), file=out)
        else:
            require(sys.argv[1] == "compare", "mode")
            run(sys.argv[2], Path(tmp))
