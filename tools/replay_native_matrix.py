"""Validate three Linux observation reports without executing their binaries."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import sys

obs = runpy.run_path(str(Path(__file__).with_name("qualify_native_observations.py")))
LANES = {"x86": ("x86_64", "x86_64"), "arm": ("aarch64", "aarch64"), "cross": ("x86_64", "aarch64")}
CONTROLS = dict(crossed="DIFFERENT", missing="UNKNOWN", empty_stdout="UNKNOWN", error_with_output="UNKNOWN")


def require(ok, label):
    if not ok:
        raise ValueError(label)


def digest(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def verify(doc, lane, run, revision):
    host, target = LANES[lane]
    require((doc["host"], doc["target"], doc["run"], doc["revision"]) ==
            (host, target, run, revision), "provenance")
    require(doc["scope"] == f"Linux {target} source-known C++ core only", "scope")
    require(doc["sources"] == {p.relative_to(obs["ROOT"]).as_posix(): obs["digest"](p.read_bytes())
                               for p in obs["SOURCES"]}, "sources")
    vectors = {k: {"sha256": obs["digest"](v), "expected": obs["reference"](v)}
               for k, v in obs["VECTORS"].items()}
    require(doc["vectors"] == vectors, "reference")
    for tool in ("qemu", "compiler"):
        require(digest(doc["tools"][tool]["sha256"]) and doc["tools"][tool]["version"], tool)
    pending = {(opt, mode) for opt in ("-O0", "-O2")
               for mode in (["host", "qemu-user"] if host == target else ["qemu-user"])}
    binaries = {}
    for trial in doc["runs"]:
        opt = trial["flags"][-1]
        pending.remove((opt, trial["mode"]))
        require(trial["flags"] == ["-std=c++17", "-static", "-Wall", "-Wextra", "-Werror", opt],
                "compiler flags")
        require(trial["machine"] == (183 if target == "aarch64" else 62), "ELF machine")
        binary = trial["binary_sha256"]
        require(digest(binary) and binaries.setdefault(opt, binary) == binary, "binary identity")
        rows = trial["observations"]
        require(rows.keys() == vectors.keys(), "vector set")
        for key, row in rows.items():
            wanted = vectors[key]["expected"]
            require(row["exit"] == 0 and row["verdict"] == obs["classify"](row, wanted) == "MATCH",
                    "observation")
        require(trial["controls"] == CONTROLS and
                obs["classify"](rows["contrast"], vectors["sample"]["expected"]) == "DIFFERENT",
                "controls")
    require(not pending and doc["verdict"] == "PASS", "incomplete trial")
    return binaries


def replay(root, run, revision):
    require(run.isdecimal() and re.fullmatch("[0-9a-f]{40}", revision), "run and checkout required")
    evidence = {}
    for lane in LANES:
        content = (root / (lane + ".json")).read_bytes()
        doc = json.loads(content)
        binaries = verify(doc, lane, run, revision)
        evidence[lane] = {"receipt_sha256": hashlib.sha256(content).hexdigest(),
                          "binaries": binaries, "observations": len(doc["runs"]) * len(doc["vectors"])}
    return {"scope": "Linux payload core only", "run": run, "revision": revision,
            "result": "MATCH", "observations": sum(v["observations"] for v in evidence.values()),
            "evidence": evidence, "android_arm64": "UNKNOWN", "joined_cre": "UNKNOWN"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--run", required=True)
    parser.add_argument("--revision", required=True)
    args = parser.parse_args()
    try:
        result = replay(args.root, args.run, args.revision)
    except (OSError, KeyError, TypeError, ValueError, AttributeError, IndexError) as error:
        print(json.dumps({"result": "UNKNOWN"}))
        print(f"Matrix rejected ({type(error).__name__})", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
