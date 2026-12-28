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


HEX = r"0[xX][0-9a-fA-F]{1,8}"
ATOM = rf"(?:param_1|{HEX}[Uu]?)"
EXPR = rf"{ATOM}(?:\s*[+*&]\s*{ATOM})*"
RETURN = re.compile(rf"\s*\{{\s*return\s+(?P<body>{EXPR});\s*\}}\s*")


def unsigned_literals(supplied):
    header = HEADER.match(supplied)
    if not header:
        return None
    match = RETURN.fullmatch(supplied, header.end())
    if not match or "param_1" not in match["body"]:
        return None
    return re.sub(rf"({HEX})[Uu]\b", r"\1", supplied)


def freeze(raw, parse):
    text = base64.b64decode(raw, validate=True).decode("ascii")
    if len(text) >= 4096 or text.count("record_offset") != 1:
        raise ValueError("unexpected helper")
    named = re.sub(r"\brecord_offset\b(?=\s*\()", "FUN_1100", text, count=1)
    if named == text:
        raise ValueError("missing declaration")
    supplied, count = HEADER.subn(r"\g<1>uint\g<2>uint\g<3>", named)
    result = {}
    for key, code in (("inferred", named), ("supplied", supplied if count else None),
                      ("unsigned_literals", unsigned_literals(supplied) if count else None)):
        if code is None:
            reason = "unsupported declaration" if not count else "unsupported literal grammar"
            result[key] = {"abstain": reason}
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
