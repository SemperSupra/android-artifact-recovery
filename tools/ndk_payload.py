"""Exercise an authored static Android NDK core under QEMU user mode, without an Android guest."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import runpy
import shutil
import stat
import struct
import subprocess
import sys
import tempfile

base = runpy.run_path(str(Path(__file__).with_name("qualify_native_observations.py")))
TARGETS = {"arm64-v8a": ("aarch64", 183), "x86_64": ("x86_64", 62)}
VERSION = "27.0.12077973"
API = 26
# The static Arm64 Bionic runtime requires 64-byte PT_TLS alignment.
# Keep this layout-only object outside the payload and its driver.
ARM_LAYOUT = 'extern "C" { alignas(64) thread_local char aar_tls_alignment; }'
SCOPE = "Static Android NDK payload on x86_64 Linux under QEMU user mode"


def require(ok, label):
    if not ok:
        raise ValueError(label)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def elf_check(data, machine):
    require(len(data) >= 64 and data[:6] == b"\x7fELF\x02\x01", "ELF class or endian")
    require(struct.unpack_from("<H", data, 18)[0] == machine, "ELF target")
    offset = struct.unpack_from("<Q", data, 32)[0]
    size, count = struct.unpack_from("<HH", data, 54)
    require(size == 56 and count and offset + size * count <= len(data), "program header bounds")
    kinds = {struct.unpack_from("<I", data, offset + size * i)[0] for i in range(count)}
    require(1 in kinds and 3 not in kinds, "load segment or dynamic interpreter")
    tls = [struct.unpack_from("<Q", data, start + 48)[0]
           for start in range(offset, offset + size * count, size)
           if struct.unpack_from("<I", data, start)[0] == 7]
    if machine == 183:
        require(len(tls) == 1 and tls[0] >= 64, "Arm64 Bionic TLS alignment")
    return tls


def identity():
    return {"run": os.environ["GITHUB_RUN_ID"], "revision": os.environ["GITHUB_SHA"]}


def preflight():
    require(platform.machine() == "aarch64" and platform.system() == "Linux", "Arm64 Linux required")
    kvm = Path("/dev/kvm")
    sdk = os.getenv("ANDROID_HOME") or os.getenv("ANDROID_SDK_ROOT")
    emulator = Path(sdk) / "emulator/emulator" if sdk else None
    return {**identity(), "host": platform.machine(), "kvm_device": kvm.exists() and stat.S_ISCHR(kvm.stat().st_mode),
            "kvm_access": os.access(kvm, os.R_OK | os.W_OK),
            "emulator_on_path": bool(shutil.which("emulator")),
            "emulator_in_sdk": bool(emulator and emulator.is_file()),
            "android_arm64_art": "NOT_EXECUTED"}


def vector_info():
    return {name: {"sha256": base["digest"](payload), "expected": base["reference"](payload)}
            for name, payload in base["VECTORS"].items()}


def sources():
    return {p.relative_to(base["ROOT"]).as_posix(): digest(p) for p in base["SOURCES"]}


def execute(abi):
    require(platform.system() == "Linux" and platform.machine() == "x86_64", "x86_64 Linux required")
    arch, machine = TARGETS[abi]
    ndk = Path(os.environ["ANDROID_HOME"]) / "ndk" / VERSION
    require("Pkg.Revision = " + VERSION in (ndk / "source.properties").read_text().splitlines(), "NDK revision")
    compiler = ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin/clang++"
    emulator = Path(shutil.which("qemu-" + arch) or "")
    require(emulator.is_file(), "missing QEMU user runtime")
    tools = {name: {"sha256": digest(path), "version": subprocess.check_output(
        [path, "--version"], text=True, timeout=15).splitlines()[0]}
        for name, path in (("compiler", compiler), ("qemu", emulator))}
    target = f"{arch}-linux-android{API}"
    result = {**identity(), "abi": abi, "scope": SCOPE, "ndk": VERSION, "target": target,
              "machine": machine, "sources": sources(), "vectors": vector_info(), "tools": tools, "trials": {}}
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "probe"
        extra = []
        if machine == 183:
            obj = Path(tmp) / "layout.o"
            subprocess.run([compiler, "--target=" + target, "-std=c++17", "-fno-emulated-tls",
                            "-x", "c++", "-c", "-", "-o", obj], input=ARM_LAYOUT.encode(),
                           timeout=45, check=True)
            result["layout"] = {"source_sha256": base["digest"](ARM_LAYOUT.encode()), "object_sha256": digest(obj)}
            extra = [obj, "-Wl,-u,aar_tls_alignment"]
        for opt in ("-O0", "-O2"):
            subprocess.run([compiler, "--target=" + target, "-static", "-std=c++17", opt, "-I", base["CPP"],
                            *base["SOURCES"][:2], *extra, "-o", binary], timeout=90, check=True)
            tls = elf_check(binary.read_bytes(), machine)
            def observe(data):
                return base["observe"]([emulator, binary], data)
            rows = {k: observe(v) for k, v in base["VECTORS"].items()}
            result["trials"][opt] = {"binary_sha256": digest(binary), "observations": rows, "tls_alignments": tls,
                                     "oversize": observe(bytes(4097))}
    return result


def verify(doc, abi, run, revision):
    arch, machine = TARGETS[abi]
    require(run.isdecimal() and len(revision) == 40 and all(c in "0123456789abcdef" for c in revision),
            "invalid invocation")
    require((doc["run"], doc["revision"], doc["abi"]) == (run, revision, abi), "trial identity")
    require(doc["scope"] == SCOPE and doc["machine"] == machine and doc["ndk"] == VERSION and
            doc["target"] == f"{arch}-linux-android{API}", "build identity")
    require(doc["sources"] == sources() and doc["vectors"] == vector_info(), "input drift")
    require(set(doc["tools"]) == {"compiler", "qemu"}, "tool coverage")
    for tool in doc["tools"].values():
        require(tool["version"] and len(bytes.fromhex(tool["sha256"])) == 32, "tool identity")
    require(set(doc["trials"]) == {"-O0", "-O2"}, "optimization coverage")
    for trial in doc["trials"].values():
        require(len(bytes.fromhex(trial["binary_sha256"])) == 32, "binary identity")
        if machine == 183:
            require(doc["layout"]["source_sha256"] == base["digest"](ARM_LAYOUT.encode()) and
                    len(bytes.fromhex(doc["layout"]["object_sha256"])) == 32, "layout object")
            require(len(trial["tls_alignments"]) == 1 and trial["tls_alignments"][0] >= 64, "alignment")
        rows = trial["observations"]
        require(rows.keys() == doc["vectors"].keys(), "vector set")
        for key, row in rows.items():
            require(base["classify"](row, doc["vectors"][key]["expected"]) == "MATCH", key)
        sample = doc["vectors"]["sample"]["expected"]
        require(base["classify"](rows["contrast"], sample) == "DIFFERENT", "one-byte contrast")
        require(base["classify"](None, sample) == "UNKNOWN", "missing")
        require(trial["oversize"]["exit"] == 2 and trial["oversize"]["stdout"] == "", "size bound")
    return {"abi": abi, "observations": 12, "result": "MATCH", "android_arm64_art": "UNKNOWN"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=[*TARGETS, "preflight"])
    parser.add_argument("file", type=Path)
    parser.add_argument("--replay", action="store_true")
    parser.add_argument("--run")
    parser.add_argument("--revision")
    args = parser.parse_args()
    if args.replay:
        if not args.run or not args.revision or args.case == "preflight":
            parser.error("replay requires an ABI, run and revision")
        doc = json.loads(args.file.read_bytes())
        return verify(doc, args.case, args.run, args.revision)
    doc = preflight() if args.case == "preflight" else execute(args.case)
    args.file.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    return doc if args.case == "preflight" else verify(doc, args.case, **identity())


if __name__ == "__main__":
    try:
        print(json.dumps(main()))
    except (ValueError, KeyError, TypeError, OSError, AttributeError, IndexError, subprocess.SubprocessError) as error:
        print(json.dumps({"result": "UNKNOWN"}))
        print(str(error), file=sys.stderr)
        sys.exit(1)
