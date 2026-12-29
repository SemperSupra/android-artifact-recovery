"""Disclosed O0 pairs on x86_64. Retain the original object addresses."""
import json
from pathlib import Path
import re
import runpy
import tempfile
import subprocess

stress = runpy.run_path(str(Path(__file__).with_name("frame_stress.py")))
require, width, digest = (stress[k] for k in ("require", "width", "digest"))
src = stress["ROOT"].parent / "goldens/frame-stress/selection.cpp"
abi = "x86_64"


def variant(source, kind):
    if kind == "original":
        return source
    if kind == "inverted":
        return source.replace("if (n != 7u)", "if (n == 7u)").replace("(n == 7u) ?", "(n != 7u) ?")
    require(kind == "positive", "kind")
    marker = "static_cast<std::int16_t>(n)"
    require(source.count(marker) == 2, "replacement sites")
    return source.replace(marker, "cells[index]", 1).replace(marker, "cells[base]")


def inspect(body):
    instructions = {}
    refs = []
    for line in body.splitlines():
        m = re.fullmatch(r"\s*([0-9a-f]+):\s+(.+)", line)
        if not m:
            require(not line.strip(), "listing format")
            continue
        pc = int(m[1], 16)
        op = " ".join(m[2].split())
        if op.startswith("R_"):
            refs.append((pc, op))
        else:
            require(pc not in instructions, "duplicate address")
            instructions[pc] = op
    if len(refs) != 1 or refs[0][1] != "R_X86_64_PLT32 record_offset-0x4":
        return "UNKNOWN"
    require(instructions.get(refs[0][0]-1, "").startswith("callq "), "call reference")
    ops = list(instructions.values())
    require(ops[:2] == ["pushq %rbp", "movq %rsp, %rbp"] and
            re.fullmatch(r"subq \$0x[0-9a-f]+, %rsp", ops[2]), "frame")
    ret = ops.index("retq")
    require(ops[ret-2:ret] == [ops[2].replace("subq", "addq"), "popq %rbp"], "restore")
    edges = []
    for pc, op in instructions.items():
        if op.startswith("j"):
            m = re.fullmatch(r"(je|jne|jmp) 0x([0-9a-f]+) <path_[de]\+0x([0-9a-f]+)>", op)
            require(m, "unknown branch")
            dst = int(m[2], 16)
            require(pc < dst <= list(instructions)[ret] and dst in instructions
                    and dst - min(instructions) == int(m[3], 16), "branch destination")
            edges.append([pc, m[1], dst])
    cond, = [e[1] for e in edges if e[1] != "jmp"]
    return dict(frame=ops[:3], edges=edges, condition=cond)


def expected(i, n, kind):
    row = stress["oracle"](i, n)
    if kind == "inverted":
        row[-2:] = row[-2:][::-1]
    if kind == "positive":
        row[-2:] = [row[2], row[2]]
    return row


def main():
    report = {}
    for kind in ("original", "inverted", "positive"):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "selection.cpp"
            source.write_text(variant(src.read_text(), kind))
            record, *build = width["build"](abi, root, source=source, paths=stress["paths"], optimization="-O0")
            require(record["helper"] == stress["study"]["HELPERS"][abi], "helper")
            reader = build[0][0].with_name("llvm-objdump")
            listing = subprocess.check_output([reader, "-dr", "--no-show-raw-insn", build[-1]],
                                              text=True, timeout=20)
            record.update(source=digest(source), listing=listing.replace(str(root), "<work>"), checks={})
            for name in ("path_d", "path_e"):
                body = listing.split("<" + name + ">:\n")[1].split("\n\n")[0]
                result = inspect(body)
                require(result != "UNKNOWN", "reference")
                removed = "\n".join(s for s in body.splitlines() if "R_" not in s)
                require(inspect(removed) == "UNKNOWN", "missing reference")
                if kind != "original":
                    before = report["original"]["checks"][name]
                    require(result["frame"] == before["frame"], "frame drift")
                    require((result["condition"] != before["condition"]) == (kind == "inverted"),
                            "predicate drift")
                record["checks"][name] = result
            stress["observe"](record, build, root)
            require(record["rows"] == [expected(i, n, kind) for i, n in stress["pairs"]], "row drift")
            record["against_original"] = record.pop("results")
            report[kind] = record
    Path("paired-native.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main()
