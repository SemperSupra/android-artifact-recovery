"""Two Arm64 controls using only our disclosed arithmetic sources and driver."""
import json
import os
from pathlib import Path
import platform
import runpy
import shutil
import subprocess
import sys
import tempfile

fixture = runpy.run_path(str(Path(__file__).with_name("frame_stress.py")))
require, digest, width, pairs = (fixture[k] for k in ("require", "digest", "width", "pairs"))
src = fixture["ROOT"].parent / "goldens"
caller = src / "frame-stress/selection.cpp"
driver = src / "caller-o0/driver.cpp"
helper = src / "decompiled-offset/helper.cpp"
kinds = ("original", "inverted", "positive")


def variant(kind):
    text = caller.read_text()
    if kind == "original":
        return text
    if kind == "inverted":
        require(text.count("(n != 7u)") == text.count("(n == 7u)") == 1, "conditions")
        return text.replace("if (n != 7u)", "if (n == 7u)").replace("(n == 7u) ?", "(n != 7u) ?")
    marker = "static_cast<std::int16_t>(n)"
    require(kind == "positive" and text.count(marker) == 2, "stores")
    return text.replace(marker, "cells[index]", 1).replace(marker, "cells[base]")


def check_listing(listing, name):
    block = listing.split("<" + name + ">:\n")[1].split("\n\n")[0]
    ops, refs = {}, []
    for line in block.splitlines():
        if not line.strip():
            continue
        pos, raw = line.split(":", 1)
        pc, op = int(pos, 16), " ".join(raw.split())
        if op.startswith("R_"):
            refs.append((pc, op))
        else:
            require(pc not in ops, "duplicate address")
            ops[pc] = op
    if len(refs) != 1 or refs[0][1] != "R_AARCH64_CALL26 record_offset":
        return "UNKNOWN"
    require(ops[refs[0][0]].startswith("bl "), "call")
    start = min(ops)
    require(list(ops) == list(range(start, start+4*len(ops), 4)), "instruction spacing")
    body = list(ops.values())
    frame = "0x30" if name == "path_d" else "0x40"
    slot = "0x20" if name == "path_d" else "0x30"
    require(body[:3] == [f"sub sp, sp, #{frame}", f"stp x29, x30, [sp, #{slot}]", f"add x29, sp, #{slot}"]
            and body[-3:] == [f"ldp x29, x30, [sp, #{slot}]", f"add sp, sp, #{frame}", "ret"], "frame")
    edges, conditions = [], []
    for pc, op in ops.items():
        if op.startswith("bl "):
            continue
        if op.startswith(("b", "cb", "tb")):
            branch, absolute, relative = op.split()
            target = int(absolute, 16)
            require(target in ops and pc < target < max(ops)
                    and relative == f"<{name}+{hex(target-start)}>", "target")
            if branch != "b":
                require(branch in ("b.eq", "b.ne") and ops[pc-4] == "subs w8, w8, #0x7", "condition")
                conditions.append(branch)
            edges.append([pc, branch, target])
    require(len(conditions) == 1, "predicate lost")
    return dict(edges=edges, condition=conditions[0], frame=frame)


def expected(kind):
    result = []
    for i, n in pairs:
        row = fixture["oracle"](i, n)
        require(row[5] != row[6], "ambiguous test")
        if kind == "inverted":
            row[5:] = row[5:][::-1]
        elif kind == "positive":
            row[5:] = [row[2], row[2]]
        result.append(row)
    return result


def execute(args):
    text = "".join(f"{i} {n}\n" for i, n in pairs)
    output = subprocess.check_output(args, input=text, text=True, timeout=30)
    return [list(map(int, row.split())) for row in output.splitlines()]


def android(source, root, kind):
    record, flags, arch, machine, obj, calls = width["build"](
        "arm64-v8a", root, source=source, paths=fixture["paths"], optimization="-O0")
    require(record["helper"] == fixture["study"]["HELPERS"]["arm64-v8a"], "helper")
    binary, tls = width["link"](root, flags, machine, obj, calls, driver)
    listing = subprocess.check_output([flags[0].with_name("llvm-objdump"), "-dr", "--no-show-raw-insn",
                                       calls], text=True, timeout=30).replace(str(root), "<work>")
    record.update(tls=tls, listing=listing, checks={})
    stripped = "\n".join(line for line in listing.splitlines() if "R_AARCH64_" not in line)
    for name in ("path_d", "path_e"):
        result = check_listing(listing, name)
        equal = (name == "path_d") != (kind == "inverted")
        require(result != "UNKNOWN" and result["condition"] == ("b.eq" if equal else "b.ne"), "direction")
        require(check_listing(stripped, name) == "UNKNOWN", "missing reference")
        record["checks"][name] = result
    return record, binary


def linux(source, root):
    cc = Path(shutil.which("g++"))
    binary = root / "probe"
    subprocess.run([cc, "-std=c++17", "-static", "-O0", source, helper, driver, "-o", binary],
                   check=True, timeout=60)
    return dict(compiler=digest(cc), helper_source=digest(helper)), binary


def main(lane):
    require(os.getenv("RUNNER_ENVIRONMENT") == "github-hosted" and platform.system() == "Linux", "host")
    require((lane, platform.machine()) in (("ndk", "x86_64"), ("linux", "aarch64")), "architecture")
    emulator = Path(shutil.which("qemu-aarch64"))
    doc = dict(run=os.environ["GITHUB_RUN_ID"], revision=os.environ["GITHUB_SHA"], lane=lane,
               machine=platform.machine(), driver=digest(driver), emulator=digest(emulator), records={})
    for kind in kinds:
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "selection.cpp"
            source.write_text(variant(kind))
            row, binary = android(source, root, kind) if lane == "ndk" else linux(source, root)
            before = digest(binary)
            if lane == "linux":
                row["direct"] = execute([binary])
                require(before == digest(binary), "native binary changed")
            rows = execute([emulator, binary])
            require(before == digest(binary), "binary changed")
            row.update(binary=before, source=digest(source), rows=rows,
                       original=fixture["numeric"](rows), missing=fixture["numeric"](rows[:-1]))
            doc["records"][kind] = row
            Path("arithmetic.json").write_text(json.dumps(doc, sort_keys=True, indent=2) + "\n")
            require(rows == expected(kind) and row["missing"] == "UNKNOWN", "numeric")
            require(row["original"] == ("MATCH" if kind == "original" else "DIFFERENT"), "contrast")
            if lane == "linux":
                require(row["direct"] == rows, "native disagreement")


if __name__ == "__main__":
    main(sys.argv[1])
