#!/usr/bin/env python3
"""Compare original and Smali-reassembled DEX on a disposable emulator."""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import zipfile

from qualify_native_observations import VECTORS, digest, reference

OUT = Path("out/art")
LIB = "libaar_golden_jni.so"
VARIANTS = ("original", "reassembled")
ABIS = {"arm64-v8a": 183, "x86_64": 62}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def inventory(apk):
    with zipfile.ZipFile(apk) as z:
        names = z.namelist()
        require(len(names) == len(set(names)), "duplicate members")
        require([n for n in names if n.endswith(".dex")] == ["classes.dex"], "expected one DEX")
        data = z.read("classes.dex")
        require(data.startswith(b"dex\n"), "missing DEX magic")
        result = {"sha256": digest(apk.read_bytes()), "dex": digest(data), "native": {}}
        for abi, machine in ABIS.items():
            elf = z.read(f"lib/{abi}/{LIB}")
            require(elf[:6] == b"\x7fELF\x02\x01" and int.from_bytes(elf[18:20], "little") == machine,
                    f"wrong ELF machine for {abi}")
            result["native"][abi] = digest(elf)
        return result


def compare(stdout):
    """Missing/ambiguous data abstains. A valid but unequal vector differs."""
    lines = [s for s in stdout.splitlines() if s.startswith("AAR ")]
    if len(lines) != len(VECTORS):
        return "UNKNOWN"
    observed = []
    for index, line in enumerate(lines):
        if not re.fullmatch(rf"AAR {index}(?: [0-9]{{1,20}}){{6}}", line):
            return "UNKNOWN"
        observed.append([int(field) for field in line.split()[2:]])
    return "MATCH" if observed == [reference(x) for x in VECTORS.values()] else "DIFFERENT"


def run(*cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=60).stdout.strip()


def execute(report, sdk, abi):
    require(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "requires a disposable GitHub-hosted runner")
    devices = run("adb", "devices").splitlines()[1:]
    require(len(devices) == 1 and re.fullmatch(r"emulator-\d+\s+device", devices[0]),
            "expected one emulator")
    adb = ["adb", "-s", devices[0].split()[0]]

    def shell(*args):
        return run(*adb, "shell", *args)

    props = {k: shell("getprop", k) for k in ("ro.build.version.sdk", "ro.product.cpu.abi",
                                              "ro.kernel.qemu", "ro.build.fingerprint")}
    report["environment"] = props
    require(props["ro.build.version.sdk"] == sdk and props["ro.product.cpu.abi"] == abi
            and props["ro.kernel.qemu"] == "1", "unexpected emulator profile")
    remote = "/data/local/tmp/aar-" + str(int(os.environ["GITHUB_RUN_ID"]))
    shell("mkdir", remote)
    inputs = OUT / "vectors.txt"
    inputs.write_bytes(b"".join(base64.b64encode(x) + b"\n" for x in VECTORS.values()))
    report["vectors"] = {name: {"sha256": digest(x), "expected": reference(x)}
                         for name, x in VECTORS.items()}
    files = report["files"] = {}

    def send(path, name):
        target = remote + "/" + name
        sha = digest(path.read_bytes())
        run(*adb, "push", str(path), target)
        shell("chmod", "444", target)
        require(shell("sha256sum", target).split()[0] == sha, f"device hash mismatch for {name}")
        files[name] = sha
        return target

    driver = send(OUT / "driver.jar", "driver.jar")
    vectors = send(inputs, "vectors.txt")
    with zipfile.ZipFile(OUT / "original.apk") as archive:
        (OUT / LIB).write_bytes(archive.read("lib/" + abi + "/" + LIB))
    send(OUT / LIB, LIB)
    require(files[LIB] == report["original"]["native"][abi], "library drift")

    def observe(label, container, vector_file):
        proc = subprocess.run([*adb, "shell", "env", "CLASSPATH=" + driver, "app_process64",
                               "/system/bin", "ArtPayloadProbe", container, remote, vector_file],
                              capture_output=True, text=True, timeout=60)
        verdict = compare(proc.stdout) if proc.returncode == 0 else "UNKNOWN"
        report["runs"][label] = {"exit": proc.returncode, "stdout": proc.stdout,
                                 "stderr": proc.stderr[-4096:], "verdict": verdict,
                                 "container": container.rsplit("/", 1)[-1],
                                 "inputs": vector_file.rsplit("/", 1)[-1]}
        print(label, verdict, proc.stdout, proc.stderr[-1500:], flush=True)
        return verdict

    for variant in VARIANTS:
        name = variant + ".apk"
        container = send(OUT / name, name)
        require(files[name] == report[variant]["sha256"], "APK drift")
        observe(variant, container, vectors)

    # Real control executions. Cross the two neighboring payloads, then omit
    # one vector. The reference stays on the runner throughout.
    lines = inputs.read_bytes().splitlines(keepends=True)
    i, j = list(VECTORS).index("sample"), list(VECTORS).index("contrast")
    crossed = lines.copy()
    crossed[i], crossed[j] = crossed[j], crossed[i]
    for label, sequence in (("crossed", crossed), ("missing", lines[:-1])):
        path = OUT / (label + ".txt")
        path.write_bytes(b"".join(sequence))
        observe(label, container, send(path, path.name))
    expected = {"original": "MATCH", "reassembled": "MATCH",
                "crossed": "DIFFERENT", "missing": "UNKNOWN"}
    for label, verdict in expected.items():
        record = report["runs"][label]
        require(record["exit"] == 0 and record["verdict"] == verdict, f"unexpected {label} outcome")
    baseline = [s for s in report["runs"]["reassembled"]["stdout"].splitlines() if s.startswith("AAR ")]
    for label in ("crossed", "missing"):
        actual = [s for s in report["runs"][label]["stdout"].splitlines() if s.startswith("AAR ")]
        wanted = baseline[:-1] if label == "missing" else baseline.copy()
        if label == "crossed":
            wanted[i] = f"AAR {i} " + baseline[j].split(" ", 2)[2]
            wanted[j] = f"AAR {j} " + baseline[i].split(" ", 2)[2]
        require(actual == wanted, f"unexpected {label} observations")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arm-api", choices=("26", "27"))
    args = parser.parse_args()
    sdk, abi = (args.arm_api, "arm64-v8a") if args.arm_api else ("35", "x86_64")
    report = {"revision": os.environ["GITHUB_SHA"], "run": os.environ["GITHUB_RUN_ID"],
              "scope": f"API {sdk} {abi} ART, reassembled DEX, original JNI library",
              "runs": {}, "verdict": "UNKNOWN"}
    try:
        for variant in VARIANTS:
            report[variant] = inventory(OUT / (variant + ".apk"))
        require(report["original"]["native"] == report["reassembled"]["native"], "native drift")
        source = OUT / "NativePayloadStats.smali"
        require(b"nativeAnalyze([B)[J" in source.read_bytes(), "missing native boundary")
        report["smali_sha256"] = digest(source.read_bytes())
        execute(report, sdk, abi)
        report["verdict"] = "PASS"
    finally:
        (OUT / "receipt.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        print("ART qualification:", report["verdict"])


if __name__ == "__main__":
    main()
