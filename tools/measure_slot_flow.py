"""Freeze U1 predictions separately from both legacy readers and runtime data."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import sys

ROOT = Path(__file__).parent
grid = runpy.run_path(str(ROOT / "caller_grid.py"))
classify = runpy.run_path(str(ROOT / "slot_flow.py"))["classify"]
require = grid["require"]
VARIANTS = ("grid", "alternate", "volatile")


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def measure(abi, reports):
    require(set(reports) == set(grid["study"]["OPTS"]), "build levels")
    result = {}
    for level, record in reports.items():
        require(record["abi"] == abi and record["optimization"] == level, "identity")
        require(set(record["blocks"]) == set(grid["paths"]), "path coverage")
        observations = {}
        for path, block in record["blocks"].items():
            lines = grid["normalized"](block)
            removed = tuple(s for s in lines if not s.startswith("R_"))
            observations[path] = dict(input=digest([abi, lines]), label=classify(abi, lines),
                                      removed=classify(abi, removed))
        result[level] = observations
    return result


def score(records):
    expected = {"path_a": "SIGN16", "path_b": "ZERO16"}
    hits = 0
    distinct = {}
    for observations in records.values():
        for path, item in observations.items():
            label = expected.get(path, "UNKNOWN")
            require(item["label"] in ("UNKNOWN", label), "false attribution")
            require(item["removed"] == "UNKNOWN", "missing reference")
            hits += item["label"] != "UNKNOWN"
            pair = (label, item["label"])
            require(distinct.setdefault(item["input"], pair) == pair, "duplicate disagreement")
    positives = [actual for label, actual in distinct.values() if label != "UNKNOWN"]
    return dict(hits=hits, positives=2 * len(records), controls=3 * len(records),
                unique_hits=sum(x != "UNKNOWN" for x in positives), unique_positives=len(positives))


def main(mode, abi):
    require(mode in ("freeze", "compare"), "mode")
    freeze = mode == "freeze"
    answers = {}
    for name in VARIANTS:
        raw = os.environ[name.upper()] if freeze else Path(name + ".json").read_bytes()
        answers[name] = measure(abi, json.loads(raw))
    seal = digest(answers)
    if freeze:
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            print("seal=" + seal, file=out)
        return
    require(seal == os.environ["SEAL"], "changed observations")
    summary = {k: score(v) for k, v in answers.items()}
    report = dict(abi=abi, seal=seal, answers=answers, summary=summary)
    Path("slot-flow.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
        for name, row in summary.items():
            print(f"{abi} {name} slot flow recognized {row['hits']}/{row['positives']}, "
                  f"{row['unique_hits']}/{row['unique_positives']} distinct. "
                  f"All {row['controls']} controls abstained.\n", file=out)


if __name__ == "__main__":
    main(*sys.argv[1:])
