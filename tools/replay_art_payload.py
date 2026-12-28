#!/usr/bin/env python3
"""Read the public ART trial offline. Never launch an emulator or execute payloads."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import zipfile


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def expected(data):
    value = 0xcbf29ce484222325
    longest = current = 0
    previous = None
    for byte in data:
        value = (value ^ byte) * 0x100000001b3 & 0xffffffffffffffff
        current = current + 1 if byte == previous else 1
        previous = byte
        longest = max(longest, current)
    return [value, len(data), data.count(0), sum(31 < x < 127 for x in data),
            longest, len(set(data))]


def check_environment(env, arm_api=None):
    require(arm_api in (None, "26", "27"), "unsupported profile")
    sdk, arch = (arm_api, "arm64-v8a") if arm_api else ("35", "x86_64")
    require(env["ro.build.version.sdk"] == sdk and env["ro.product.cpu.abi"] == arch
            and env["ro.kernel.qemu"] == "1", "unexpected environment")
    return sdk, arch


def replay(root, revision, arm_api=None):
    report = json.loads((root / "receipt.json").read_bytes())
    require(report["revision"] == revision, "revision mismatch")
    sdk, arch = check_environment(report["environment"], arm_api)
    require(report["scope"] == f"API {sdk} {arch} ART, reassembled DEX, original JNI library", "scope")
    files = report["files"]
    lib = "libaar_golden_jni.so"
    for name in ("driver.jar", "vectors.txt", "crossed.txt", "missing.txt",
                 "original.apk", "reassembled.apk", lib):
        require(files[name] == sha((root / name).read_bytes()), name)
    require(report["smali_sha256"] == sha((root / "NativePayloadStats.smali").read_bytes()),
            "managed representation mismatch")
    for variant in ("original", "reassembled"):
        apk = variant + ".apk"
        require(report[variant]["sha256"] == files[apk], apk)
        with zipfile.ZipFile(root / apk) as archive:
            require(archive.testzip() is None, "ZIP check failed")
            names = archive.namelist()
            require(len(set(names)) == len(names) and
                    [n for n in names if n.endswith(".dex")] == ["classes.dex"], "unexpected DEX set")
            require(sha(archive.read("classes.dex")) == report[variant]["dex"], "DEX mismatch")
            for abi in ("arm64-v8a", "x86_64"):
                actual = sha(archive.read("lib/" + abi + "/" + lib))
                require(actual == report[variant]["native"][abi] == report["original"]["native"][abi], abi)
    require(files[lib] == report["original"]["native"][arch], "wrong JNI input")
    vectors = [b"", bytes.fromhex("004141417fff"), bytes.fromhex("004141427fff"),
               bytes([0, 31, 32, 126, 127, 128, 255]), bytes(range(256)), bytes(4096)]
    names = ("empty", "sample", "contrast", "ascii_edges", "all_bytes", "full_run")
    require(report["vectors"] == {name: {"sha256": sha(data), "expected": expected(data)}
                                  for name, data in zip(names, vectors)}, "reference drift")
    require(set(report["runs"]) == {"original", "reassembled", "crossed", "missing"}, "run set")
    crossed = [vectors[i] for i in [0, 2, 1, 3, 4, 5]]
    for label, inputs, verdict in (("original", vectors, "MATCH"),
                                   ("reassembled", vectors, "MATCH"),
                                   ("crossed", crossed, "DIFFERENT"),
                                   ("missing", vectors[:-1], "UNKNOWN")):
        run = report["runs"][label]
        container = "original.apk" if label == "original" else "reassembled.apk"
        filename = ("vectors" if label in ("original", "reassembled") else label) + ".txt"
        require(run["container"] == container and run["inputs"] == filename, f"{label} inputs")
        lines = (root / filename).read_bytes().splitlines()
        require([base64.b64decode(x, validate=True) for x in lines] == inputs, filename)
        actual = [line for line in run["stdout"].splitlines() if line.startswith("AAR ")]
        wanted = [f"AAR {i} " + " ".join(map(str, expected(x))) for i, x in enumerate(inputs)]
        require(actual == wanted and run["exit"] == 0 and run["verdict"] == verdict, label)
    require(report["verdict"] == "PASS", "trial incomplete")
    return {"revision": revision, "run": report["run"], "verdict": "PASS",
            "scope": f"recorded API {sdk} {arch} ART outputs, original native library",
            "dex_changed": report["original"]["dex"] != report["reassembled"]["dex"],
            "observations": {name: r["verdict"] for name, r in report["runs"].items()}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--revision", required=True, help="expected checkout SHA from the workflow log")
    parser.add_argument("--arm-api", choices=("26", "27"))
    args = parser.parse_args()
    print(json.dumps(replay(args.directory, args.revision, args.arm_api), indent=2))
