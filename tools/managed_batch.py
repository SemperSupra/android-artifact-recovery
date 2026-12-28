#!/usr/bin/env python3
"""Source-owned Java → DEX → raw JADX Java → DEX experiment. One case per runner."""
import argparse
import calendar
import hashlib
import itertools
import json
import math
import os
from pathlib import Path
import subprocess
import zipfile

CASES = {
    "Month": [200002, 190002, 202402, 210002, 101, 202300, 202313, 202304, 202312,
              999912, 1000001, -1, 202302, 240002, 202309, 202301],
    "Streak": [0, -1, 7, 11, 100, 101, 1212, 222103, 120003, 33322333, 1000000000,
               12233445, 445555, 2147483647, 909090909, 1111111111],
    "Fare": [0, -1, 9, 10, 11, 25, 26, 55, 56, 70, 71, 325, 326, 1440, 1441, 100],
}
GOLDENS = Path("goldens/managed-batches")
OUT = Path("out/managed")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def reference(case, x):
    if case == "Month":
        year, month = divmod(x, 100)
        return calendar.monthrange(year, month)[1] if 1 <= year <= 9999 and 1 <= month <= 12 else -1
    if case == "Streak":
        return -1 if x < 0 else max(len(list(g)) for _, g in itertools.groupby(str(x)))
    if case == "Fare":
        if not 0 <= x <= 1440:
            return -1
        quarters = math.ceil(max(0, x - 10) / 15)
        return min(1800, sum(125 if i < 4 else 75 for i in range(quarters)))
    raise ValueError(case)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def command(*args):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, text=True, timeout=90).stdout.strip()


def classify(result, wanted):
    if result["exit"] != 0:
        return "UNKNOWN"
    rows = [s for s in result["stdout"].splitlines() if s.startswith("ROW ")]
    if len(rows) != len(wanted):
        return "UNKNOWN"
    try:
        pairs = [list(map(int, row.split()[1:])) for row in rows]
    except ValueError:
        return "UNKNOWN"
    if any(len(pair) != 2 for pair in pairs):
        return "UNKNOWN"
    return "MATCH" if pairs == wanted else "DIFFERENT"


def observe(report, label, cmd, inputs):
    case = report["case"]
    cp = subprocess.run([*cmd, "golden.Probe", case, *map(str, inputs)],
                        text=True, capture_output=True, timeout=45)
    record = {"exit": cp.returncode, "stdout": cp.stdout, "stderr": cp.stderr[-2048:],
              "inputs": inputs}
    report["runs"][label] = record
    record["verdict"] = classify(record, report["expected"])
    print(label, record["verdict"], record["stderr"][:512], flush=True)


def check(report):
    name = report["case"]
    inputs = CASES[name]
    rows = [[x, reference(name, x)] for x in inputs]
    require(report["expected"] == rows, "reference drift")
    require(report["source"] == sha(GOLDENS / (name + ".java")), "source drift")
    require(report["probe"] == sha(GOLDENS / "Probe.java"), "probe drift")
    expected = {"host-original": "MATCH", "host-recovered": "MATCH",
                "art-original": "MATCH", "art-recovered": "MATCH",
                "art-contrast": "DIFFERENT", "art-missing": "UNKNOWN"}
    require(set(report["runs"]) == set(expected), "incomplete trial")
    for label, verdict in expected.items():
        rec = report["runs"][label]
        sequence = inputs
        if label == "art-contrast":
            sequence = inputs[::-1]
        elif label == "art-missing":
            sequence = inputs[:-1]
        require(rec["inputs"] == sequence, label + " input drift")
        require(rec["verdict"] == classify(rec, rows) == verdict, label + " verdict")
        require(classify(rec, [[x, reference(name, x)] for x in sequence]) == "MATCH",
                label + " unexpected observations")
    require(report["device_files"] == report["containers"], "device identity mismatch")
    require(set(report["containers"]) == {"driver", "original", "recovered"}, "missing container")
    require(report["profile"][:3] == ["35", "x86_64", "1"], "wrong emulator")


def build(report):
    case = report["case"]
    platform = Path(os.environ["ANDROID_HOME"]) / "platforms/android-35/android.jar"
    d8 = Path(os.environ["ANDROID_HOME"]) / "build-tools/35.0.0/d8"
    jadx = Path(os.environ["RUNNER_TEMP"]) / "jadx/bin/jadx"
    report["tools"] = {"javac": command("javac", "-version"), "d8": command(d8, "--version"),
                       "jadx": command(jadx, "--version"), "platform_sha256": sha(platform)}
    report["containers"] = {}
    report["dex"] = {}

    def compile_one(label, source, cls):
        classes = OUT / label
        classes.mkdir()
        # Never put the original, probe or another implementation on the compiler path.
        command("javac", "--release", "8", "-g:none", "-proc:none", "-classpath", classes,
                "-d", classes, source)
        bytecode = classes / "golden" / (cls + ".class")
        require(list(classes.rglob("*.class")) == [bytecode], "unexpected class set")
        target = OUT / (label + ".jar")
        command(d8, "--release", "--min-api", "26", "--lib", platform, "--output", target, bytecode)
        with zipfile.ZipFile(target) as jar:
            require(jar.namelist() == ["classes.dex"], "unexpected DEX set")
            report["dex"][label] = hashlib.sha256(jar.read("classes.dex")).hexdigest()
        report["containers"][label] = sha(target)

    compile_one("driver", GOLDENS / "Probe.java", "Probe")
    compile_one("original", GOLDENS / (case + ".java"), case)
    with zipfile.ZipFile(OUT / "original.jar") as original:
        (OUT / "original.dex").write_bytes(original.read("classes.dex"))
    command(jadx, "--no-res", "-d", OUT / "decoded", OUT / "original.dex")
    source = OUT / "decoded/sources/golden" / (case + ".java")
    report["raw_java"] = sha(source)
    compile_one("recovered", source, case)
    require(report["raw_java"] == sha(source), "recovered source changed")
    for label in ("original", "recovered"):
        observe(report, "host-" + label, ["java", "-cp", f"{OUT}/driver:{OUT}/{label}"], CASES[case])


def android(report):
    require(os.environ.get("GITHUB_ACTIONS") == "true" and
            os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted", "disposable hosted runner required")
    devices = command("adb", "devices").splitlines()[1:]
    require(len(devices) == 1 and devices[0].startswith("emulator-") and
            devices[0].split()[-1] == "device", "one emulator required")
    adb = ["adb", "-s", devices[0].split()[0]]

    def shell(*args):
        return command(*adb, "shell", *args)

    report["profile"] = [shell("getprop", key) for key in
                         ("ro.build.version.sdk", "ro.product.cpu.abi", "ro.kernel.qemu", "ro.build.fingerprint")]
    require(report["profile"][:3] == ["35", "x86_64", "1"], "unexpected profile")
    remote = "/data/local/tmp/batch-" + str(int(report["run"]))
    shell("mkdir", remote)
    report["device_files"] = {}
    for label, expected in report["containers"].items():
        target = remote + "/" + label + ".jar"
        command(*adb, "push", OUT / (label + ".jar"), target)
        shell("chmod", "444", target)
        report["device_files"][label] = shell("sha256sum", target).split()[0]
        require(report["device_files"][label] == expected, label + " device hash")
    inputs = CASES[report["case"]]
    for label, sequence in (("original", inputs), ("recovered", inputs),
                            ("contrast", inputs[::-1]), ("missing", inputs[:-1])):
        impl = "original" if label == "original" else "recovered"
        path = f"{remote}/driver.jar:{remote}/{impl}.jar"
        observe(report, "art-" + label,
                [*adb, "shell", "env", "CLASSPATH=" + path, "app_process", "/system/bin"], sequence)


def replay(path, case, revision):
    report = json.loads((path / "receipt.json").read_bytes())
    require(report["case"] == case and report["revision"] == revision, "case or revision drift")
    require(report["verdict"] == "PASS", "trial incomplete")
    check(report)
    for label in ("driver", "original", "recovered"):
        target = path / (label + ".jar")
        require(sha(target) == report["containers"][label], label + " JAR drift")
        with zipfile.ZipFile(target) as jar:
            require(jar.namelist() == ["classes.dex"], "unexpected DEX set")
            require(hashlib.sha256(jar.read("classes.dex")).hexdigest() == report["dex"][label],
                    label + " DEX drift")
    source = path / "decoded/sources/golden" / (case + ".java")
    require(sha(source) == report["raw_java"], "raw source drift")
    return {"case": case, "run": report["run"], "revision": revision, "verdict": "PASS",
            "inputs": len(report["expected"]), "dex_changed": report["dex"]["original"] != report["dex"]["recovered"],
            "observations": {k: v["verdict"] for k, v in report["runs"].items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=CASES)
    parser.add_argument("--replay", type=Path, help="check the unpacked artifact offline without running Java or adb")
    parser.add_argument("--revision", help="expected checkout SHA from the CI checkout step")
    args = parser.parse_args()
    if args.replay:
        if not args.revision:
            parser.error("--replay requires --revision")
        print(json.dumps(replay(args.replay, args.case, args.revision), indent=2))
        return
    if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        parser.error("build and device execution require a disposable hosted runner")
    case = args.case
    OUT.mkdir(parents=True)
    report = {"case": case, "revision": os.environ["GITHUB_SHA"], "run": os.environ["GITHUB_RUN_ID"],
              "source": sha(GOLDENS / (case + ".java")), "probe": sha(GOLDENS / "Probe.java"),
              "expected": [[x, reference(case, x)] for x in CASES[case]], "runs": {}, "verdict": "UNKNOWN"}
    try:
        build(report)
        android(report)
        check(report)
        report["verdict"] = "PASS"
    finally:
        (OUT / "receipt.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        print(case, report["verdict"])


if __name__ == "__main__":
    main()
