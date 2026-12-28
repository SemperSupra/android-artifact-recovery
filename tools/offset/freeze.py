"""Parse a bounded Ghidra observation without access to the evaluator inputs."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import runpy

PIN = "bc94bc62787c76adfcfff6c5ef8a1821580fc5cac0d9e456a08c3dfc5b383b26"
TYPE = r"(?:uint|int|undefined4)"
HEADER = re.compile(r"^(\s*)" + TYPE + r"(\s+FUN_1100\s*\(\s*)" + TYPE + r"(\s+param_1\s*\))")


def freeze(raw, parse):
    text = base64.b64decode(raw, validate=True).decode("ascii")
    if len(text) >= 4096 or text.count("record_offset") != 1:
        raise ValueError("unexpected helper")
    named = re.sub(r"\brecord_offset\b(?=\s*\()", "FUN_1100", text, count=1)
    if named == text:
        raise ValueError("missing declaration")
    supplied, count = HEADER.subn(r"\g<1>uint\g<2>uint\g<3>", named)
    result = {}
    for key, code in (("inferred", named), ("supplied", supplied if count else None)):
        if code is None:
            result[key] = {"abstain": "unsupported declaration"}
            continue
        try:
            result[key] = {"ir": parse(code)}
        except (ValueError, SyntaxError) as error:
            result[key] = {"abstain": str(error)}
    return result


if __name__ == "__main__":
    if hashlib.sha256(Path("parser.py").read_bytes()).hexdigest() != PIN:
        raise ValueError("parser drift")
    parse = runpy.run_path("parser.py")["parse_c"]
    for key in ("arm", "x86"):
        raw = os.environ[key.upper()]
        result = {"parser": PIN, "raw": raw, "candidates": freeze(raw, parse)}
        print(key + "=" + json.dumps(result, sort_keys=True))
