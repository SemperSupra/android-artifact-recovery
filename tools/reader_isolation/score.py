"""Only the downstream job opens the expected label map."""
import hashlib
import json
import os
from pathlib import Path

INPUTS_SHA256 = "37e396de293ff8e8024c02f0b971a73ec70577b591924d46871dfe5e07a230e0"
LABELS = dict(path_a="SIGN16", path_b="ZERO16", path_c="UNKNOWN", path_d="UNKNOWN", path_e="UNKNOWN")


def encode(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False)


def training_inputs(abi):
    path = Path(__file__).with_name("training-inputs.json")
    raw = path.read_text(encoding="utf8")
    if hashlib.sha256(raw.encode()).hexdigest() != INPUTS_SHA256:
        raise ValueError("training input pin")
    inputs = json.loads(raw)
    if abi not in inputs:
        raise ValueError("unknown ABI")
    return inputs[abi]


def score(raw, digest, abi, run, sha):
    if hashlib.sha256(raw.encode()).hexdigest() != digest:
        raise ValueError("report digest")
    doc = json.loads(raw)
    if type(doc) is not dict or encode(doc) != raw:
        raise ValueError("noncanonical report")
    expected = training_inputs(abi)
    expected.update(run=run, revision=sha, first=LABELS, reverse=LABELS,
                    removed=dict.fromkeys(LABELS, "UNKNOWN"))
    if set(doc) != set(expected):
        raise ValueError("report fields")
    # Canonical comparisons distinguish booleans from integer flags.
    for field, value in expected.items():
        if encode(doc[field]) != encode(value):
            raise ValueError("unexpected training report field: " + field)
    return doc


if __name__ == "__main__":
    for key, abi in (("ARM", "arm64-v8a"), ("X86", "x86_64")):
        raw = os.environ[key]
        digest = os.environ[key + "_SHA"]
        doc = score(raw, digest, abi, os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_SHA"])
        Path(abi + ".json").write_text(json.dumps({"digest": digest, "report": doc}, indent=2) + "\n")
        print(abi, "five expected labels, reverse order consistent, five missing references UNKNOWN")
