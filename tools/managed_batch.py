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
import secrets
import subprocess
import zipfile

CASES = {
    "Month": [200002, 190002, 202402, 210002, 101, 202300, 202313, 202304, 202312,
              999912, 1000001, -1, 202302, 240002, 202309, 202301],
    "Streak": [0, -1, 7, 11, 100, 101, 1212, 222103, 120003, 33322333, 1000000000,
               12233445, 445555, 2147483647, 909090909, 1111111111],
    "Fare": [0, -1, 9, 10, 11, 25, 26, 55, 56, 70, 71, 325, 326, 1440, 1441, 100],
    "Clock": [-2147483648, -1441, -1440, -1, 0, 1, 1440, 2147483647],
    "Bins": [-2147483648, -1, 0, 1, 23, 24, 25, 2147483647],
    "Clamp": [-2147483648, -129, -128, -127, 0, 127, 128, 2147483647],
    "Ticket": [99, 105, 106, 215, 316, 446, 499, 500],
    "Turns": [-1, 0, 111, 121, 1221, 54321, 101010, 2147483647],
    "Ratio": [-2147483648, -1, 0, 1, 7, 1200, 1201, 2147483647],
}
STATEFUL = ("Ledger", "Peak", "Series")
RESET_AT = 3
CASES.update({name: [5, 4, 2, 1, -3, 0, 25, -30] for name in STATEFUL})
MUTATIONS = {
    **{name: ("session.step(x)", f"new {name}Memory().step(x)") for name in STATEFUL},
    "Ticket": ("case 1: return 30", "case 1: return 35"),
    "Turns": ("turns++", "turns += 2"),
    "Ratio": ("return -2", "return -3"),
    "Clock": ("minute < 0", "minute <= 0"),
    "Bins": ("(x - 1)", "(x - 0)"),
    "Clamp": ("return 127", "return 126"),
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
    if case == "Clock":
        return x % 1440
    if case == "Bins":
        return -1 if x < 0 else (x + 23) // 24
    if case == "Clamp":
        return min(127, max(-128, x))
    if case == "Ticket":
        zone, minutes = divmod(x, 100)
        if zone not in range(1, 5):
            return -1
        return min(300, len(range(5, minutes, 10)) * (30, 45, 45, 70)[zone - 1])
    if case == "Turns":
        if x < 0:
            return -1
        digits = [digit for digit, _ in itertools.groupby(str(x))]
        return sum((a < b) != (b < c) for a, b, c in zip(digits, digits[1:], digits[2:]))
    if case == "Ratio":
        return -1 if x < 0 else (-2 if x == 0 else 1200 // x)
    raise ValueError(case)


def faulty(case, x):
    if case == "Ticket" and 100 <= x < 200:
        return min(300, len(range(5, x % 100, 10)) * 35)
    if case == "Turns" and x >= 0:
        return 2 * reference(case, x)
    if case == "Ratio" and x == 0:
        return -3
    if case == "Clock" and x % 1440 == 0:
        return 1440
    if case == "Bins" and x > 0 and x % 24 == 0:
        return reference(case, x) + 1
    if case == "Clamp" and x > 127:
        return 126
    return reference(case, x)


def trial_inputs(case, seed):
    values = CASES[case].copy()
    if case in MUTATIONS:
        require(isinstance(seed, str) and len(seed) == 32 and
                all(c in "0123456789abcdef" for c in seed), "invalid sampling seed")
        for i in itertools.count():
            digest = hashlib.sha256(f"{case}/{seed}/{i}".encode()).digest()
            x = int.from_bytes(digest[:4], "big") % 4001 - 2000
            if x not in values:
                values.append(x)
            if len(values) == 24:
                break
    return values


def expected_rows(case, inputs, mutant=False):
    if case not in STATEFUL:
        oracle = faulty if mutant else reference
        return [[x, oracle(case, x)] for x in inputs]
    rows = []
    state = 0
    for x in inputs:
        if mutant:
            state = 0
        if case == "Ledger":
            state = min(20, max(0, state + x))
        elif case == "Peak":
            state = max(state, x) if x else 0
        else:
            state = state + 1 if x > 0 else 0
        rows.append([x, state])
    return rows


def recovery_verdict(case):
    # A reproduced negative fixture. Never report raw Peak recovery as a pass.
    return "DIFFERENT" if case == "Peak" else "PASS"


def peak_candidate(raw):
    # Fixture-specific, source-informed hypothesis. Never edit the raw artifact.
    marker = b"if (i > this.state) {\n            }"
    require(raw.count(marker) == 1, "Peak branch changed")
    return raw.replace(marker, b"if (i > this.state) {\n                this.state = i;\n            }")


def comparison_rows(rows, label):
    return rows[RESET_AT:] if label.endswith("-reset") else rows


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def command(*args):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, text=True, timeout=90).stdout.strip()


def classify(result, wanted):
    if result["exit"] != 0:
        return "UNKNOWN"
    rows = result["stdout"].splitlines()
    if len(rows) != len(wanted) or any(not s.startswith("ROW ") for s in rows):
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
    record["verdict"] = classify(record, comparison_rows(report["expected"], label))
    print(label, record["verdict"], record["stderr"][:512], flush=True)


def check(report):
    name = report["case"]
    inputs = trial_inputs(name, report.get("seed"))
    rows = expected_rows(name, inputs)
    require(report["expected"] == rows, "reference drift")
    require(report["source"] == sha(GOLDENS / (name + ".java")), "source drift")
    require(report["probe"] == sha(GOLDENS / "Probe.java"), "probe drift")
    expected = {"host-original": "MATCH", "host-recovered": "MATCH",
                "art-original": "MATCH", "art-recovered": "MATCH",
                "art-contrast": "DIFFERENT", "art-missing": "UNKNOWN"}
    labels = {"driver", "original", "recovered"}
    if name in STATEFUL:
        labels.add("assembly")
        expected.update({"art-assembly": "MATCH", "art-assembly-reset": "DIFFERENT"})
        check_sweep(name, report["sweep"])
        require(report["helper_source"] == sha(GOLDENS / (name + "Memory.java")), "helper drift")
        for vm in ("host", "art"):
            for impl in ("original", "recovered"):
                expected[f"{vm}-{impl}-reset"] = "DIFFERENT"
    if name in MUTATIONS:
        labels.add("mutant")
        expected.update({"host-mutant": "DIFFERENT", "art-mutant": "DIFFERENT"})
        require(report["dex"]["original"] != report["dex"]["mutant"], "inactive mutation")
    if name == "Peak":
        labels.add("candidate")
        require(report["dex"]["recovered"] ==
                "610a07ac65c084924a5b715c2c60ca17cbdf86bbf64d16493825425e8577e76f",
                "review changed raw Peak DEX")
        for vm in ("host", "art"):
            expected[f"{vm}-recovered"] = "DIFFERENT"
            expected[f"{vm}-candidate"] = "MATCH"
            expected[f"{vm}-candidate-reset"] = "DIFFERENT"
    require(set(report["runs"]) == set(expected), "incomplete trial")
    for label, verdict in expected.items():
        rec = report["runs"][label]
        sequence = inputs
        if label.endswith("-reset"):
            sequence = inputs[RESET_AT:]
        elif label == "art-contrast":
            sequence = inputs[::-1]
        elif label == "art-missing":
            sequence = inputs[:-1]
        require(rec["inputs"] == sequence, label + " input drift")
        require(rec["verdict"] == classify(rec, comparison_rows(rows, label)) == verdict, label + " verdict")
        actual = expected_rows(name, sequence, mutant=label.endswith("-mutant"))
        if name == "Peak" and ("-recovered" in label or label in ("art-contrast", "art-missing")):
            actual = [[x, 0] for x in sequence]
        require(classify(rec, actual) == "MATCH",
                label + " unexpected observations")
    require(report["device_files"] == report["containers"], "device identity mismatch")
    require(set(report["containers"]) == set(report["dex"]) == labels, "missing container")
    require(report["profile"][:3] == ["35", "x86_64", "1"], "wrong emulator")


def reassemble(report, platform):
    """Feed the original DEX to Apktool in a resource-free APK. No Java overlay."""
    tools = platform.parents[2] / "build-tools/35.0.0"
    apktool = Path(os.environ["RUNNER_TEMP"]) / "apktool.jar"
    report["tools"]["apktool_sha256"] = sha(apktool)
    manifest = OUT / "AndroidManifest.xml"
    manifest.write_text('<manifest package="golden.trial"><application/></manifest>')
    apk = OUT / "input.apk"
    command(tools / "aapt2", "link", "-I", platform, "--manifest", manifest, "-o", apk)
    with zipfile.ZipFile(apk, "a") as package:
        package.write(OUT / "original.dex", "classes.dex")
    tree = OUT / "assembly"
    command("java", "-jar", apktool, "d", "-r", "-o", tree, apk)
    report["smali"] = smali_hashes(OUT, report["case"])
    require(not (tree / "classes.dex").exists(), "unexpected DEX passthrough")
    rebuilt = OUT / "rebuilt.apk"
    command("java", "-jar", apktool, "b", "-f", "-o", rebuilt, tree)
    with zipfile.ZipFile(rebuilt) as package:
        require(package.namelist().count("classes.dex") == 1, "missing or duplicate DEX")
        data = package.read("classes.dex")
    jar = OUT / "assembly.jar"
    with zipfile.ZipFile(jar, "w") as archive:
        archive.writestr("classes.dex", data)
    report["dex"]["assembly"] = hashlib.sha256(data).hexdigest()
    report["containers"]["assembly"] = sha(jar)


def smali_hashes(root, case):
    files = root / "assembly/smali/golden"
    require({p.stem for p in files.glob("*.smali")} == {case, case + "Memory"}, "assembly class set")
    return {p.name: sha(p) for p in files.glob("*.smali")}


def sequences():
    for length in (1, 2, 3):
        yield from itertools.product((-1, 0, 1, 2), repeat=length)


def sweep_inputs(case):
    reset = -30 if case == "Ledger" else 0
    return [x for seq in sequences() for x in (reset, *seq)]


def sweep_result(case, outputs):
    """Find the first failing prefix in length order without assuming a specific fault."""
    require(len(outputs) == len(sweep_inputs(case)), "incomplete sweep")
    offset, failures, first = 0, 0, None
    for seq in sequences():
        require(outputs[offset] == 0, "reset barrier failed")
        offset += 1
        for index, (_, wanted) in enumerate(expected_rows(case, seq)):
            got = outputs[offset + index]
            if got != wanted:
                failures += 1
                if first is None:
                    first = {"inputs": list(seq[:index + 1]), "expected": wanted, "observed": got}
                break
        offset += len(seq)
    return {"failed_sequences": failures, "first": first}


def sweep_paths(case):
    paths = ["original", "recovered", "assembly", "mutant"]
    if case == "Peak":
        paths.append("candidate")
    return paths


def sweep(report, adb, remote):
    case = report["case"]
    inputs = sweep_inputs(case)
    report["sweep"] = {}
    for label in sweep_paths(case):
        path = f"{remote}/driver.jar:{remote}/{label}.jar"

        def run(values):
            raw = command(*adb, "shell", "env", "CLASSPATH=" + path, "app_process",
                          "/system/bin", "golden.Probe", case, *map(str, values))
            lines = raw.splitlines()
            require(len(lines) == len(values), "incomplete ART output")
            outputs = [int(line.split()[-1]) for line in lines]
            require(lines == [f"ROW {x} {y}" for x, y in zip(values, outputs)], "ART row drift")
            return outputs

        outputs = run(inputs)
        result = sweep_result(case, outputs)
        witness = result["first"]
        record = {"outputs": outputs, "result": result}
        if witness:
            record["fresh"] = run(witness["inputs"])
        report["sweep"][label] = record
        print("sweep", label, result, flush=True)


def check_sweep(case, records):
    require(set(records) == set(sweep_paths(case)), "sweep paths")
    inputs = sweep_inputs(case)
    for label, record in records.items():
        outputs = record["outputs"]
        result = sweep_result(case, outputs)
        require(record["result"] == result, "sweep summary drift")
        wanted = expected_rows(case, inputs, mutant=label == "mutant")
        if case == "Peak" and label == "recovered":
            wanted = [[x, 0] for x in inputs]
        require(outputs == [y for _, y in wanted], "unexpected sweep behavior")
        witness = result["first"]
        if witness:
            fresh = expected_rows(case, witness["inputs"], mutant=label == "mutant")
            values = [y for _, y in fresh] if label == "mutant" else [0] * len(fresh)
            require(record["fresh"] == values and values[-1] == witness["observed"],
                    "fresh process did not reproduce discrepancy")
        else:
            require("fresh" not in record, "unexpected fresh trial")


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
        sources = [source]
        if cls in STATEFUL:
            directory = source.parent if label in ("recovered", "candidate") else GOLDENS
            sources.append(directory / (cls + "Memory.java"))
        command("javac", "--release", "8", "-g:none", "-proc:none", "-classpath", classes,
                "-d", classes, *sources)
        bytecode = [classes / "golden" / (p.stem + ".class") for p in sources]
        require(set(classes.rglob("*.class")) == set(bytecode), "unexpected class set")
        target = OUT / (label + ".jar")
        command(d8, "--release", "--min-api", "26", "--lib", platform, "--output", target, *bytecode)
        with zipfile.ZipFile(target) as jar:
            require(jar.namelist() == ["classes.dex"], "unexpected DEX set")
            report["dex"][label] = hashlib.sha256(jar.read("classes.dex")).hexdigest()
        report["containers"][label] = sha(target)

    compile_one("driver", GOLDENS / "Probe.java", "Probe")
    compile_one("original", GOLDENS / (case + ".java"), case)
    with zipfile.ZipFile(OUT / "original.jar") as original:
        (OUT / "original.dex").write_bytes(original.read("classes.dex"))
    if case in STATEFUL:
        reassemble(report, platform)
    command(jadx, "--no-res", "-d", OUT / "decoded", OUT / "original.dex")
    source = OUT / "decoded/sources/golden" / (case + ".java")
    report["raw_java"] = sha(source)
    if case in STATEFUL:
        helper = case + "Memory.java"
        report["helper_source"] = sha(GOLDENS / helper)
        report["raw_helper"] = sha(source.parent / helper)
    compile_one("recovered", source, case)
    if case in STATEFUL:
        require(report["raw_helper"] == sha(source.parent / helper), "recovered helper changed")
    require(report["raw_java"] == sha(source), "recovered source changed")
    implementations = ["original", "recovered"]
    if case == "Peak":
        overlay = OUT / "overlay"
        overlay.mkdir()
        (overlay / source.name).write_bytes(source.read_bytes())
        patched = overlay / helper
        patched.write_bytes(peak_candidate((source.parent / helper).read_bytes()))
        report["candidate_helper"] = sha(patched)
        compile_one("candidate", overlay / source.name, case)
        implementations.append("candidate")
    if case in MUTATIONS:
        before, after = MUTATIONS[case]
        text = (GOLDENS / (case + ".java")).read_text()
        require(text.count(before) == 1, "mutation site drift")
        mutant = OUT / (case + ".java")
        mutant.write_text(text.replace(before, after))
        compile_one("mutant", mutant, case)
        implementations.append("mutant")
        # Draw new examples after compilation. Save the seed for offline verification.
        report["seed"] = secrets.token_hex(16)
    inputs = trial_inputs(case, report.get("seed"))
    report["expected"] = expected_rows(case, inputs)
    for label in implementations:
        cmd = ["java", "-cp", f"{OUT}/driver:{OUT}/{label}"]
        observe(report, "host-" + label, cmd, inputs)
        if case in STATEFUL and label != "mutant":
            observe(report, f"host-{label}-reset", cmd, inputs[RESET_AT:])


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
    inputs = trial_inputs(report["case"], report.get("seed"))
    trials = {"original": inputs, "recovered": inputs, "contrast": inputs[::-1], "missing": inputs[:-1]}
    if report["case"] in MUTATIONS:
        trials["mutant"] = inputs
    if report["case"] == "Peak":
        trials["candidate"] = inputs
    if report["case"] in STATEFUL:
        trials["assembly"] = inputs
        sweep(report, adb, remote)
    for label, sequence in trials.items():
        impl = label if label in ("original", "mutant", "candidate", "assembly") else "recovered"
        path = f"{remote}/driver.jar:{remote}/{impl}.jar"
        cmd = [*adb, "shell", "env", "CLASSPATH=" + path, "app_process", "/system/bin"]
        observe(report, "art-" + label, cmd, sequence)
        if report["case"] in STATEFUL and label in ("original", "recovered", "candidate", "assembly"):
            observe(report, f"art-{label}-reset", cmd, inputs[RESET_AT:])


def replay(path, case, revision):
    report = json.loads((path / "receipt.json").read_bytes())
    require(report["case"] == case and report["revision"] == revision, "case or revision drift")
    require(report["verdict"] == recovery_verdict(case), "trial incomplete")
    check(report)
    for label in report["containers"]:
        target = path / (label + ".jar")
        require(sha(target) == report["containers"][label], label + " JAR drift")
        with zipfile.ZipFile(target) as jar:
            require(jar.namelist() == ["classes.dex"], "unexpected DEX set")
            require(hashlib.sha256(jar.read("classes.dex")).hexdigest() == report["dex"][label],
                    label + " DEX drift")
    source = path / "decoded/sources/golden" / (case + ".java")
    require(sha(source) == report["raw_java"], "raw source drift")
    if case in STATEFUL:
        require(report["smali"] == smali_hashes(path, case), "smali drift")
        require(sha(source.parent / (case + "Memory.java")) == report["raw_helper"], "raw helper drift")
    if case == "Peak":
        overlay = path / "overlay"
        require(sha(overlay / source.name) == report["raw_java"], "candidate entry drift")
        patched = overlay / "PeakMemory.java"
        raw = (source.parent / patched.name).read_bytes()
        require(patched.read_bytes() == peak_candidate(raw) and sha(patched) == report["candidate_helper"],
                "candidate source drift")
    return {"case": case, "run": report["run"], "revision": revision, "verdict": report["verdict"],
            "inputs": len(report["expected"]), "dex_changed": report["dex"]["original"] != report["dex"]["recovered"],
            **({"sweep": {k: v["result"] for k, v in report["sweep"].items()}} if case in STATEFUL else {}),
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
              "expected": [], "runs": {}, "verdict": "UNKNOWN"}
    try:
        build(report)
        android(report)
        check(report)
        report["verdict"] = recovery_verdict(case)
    finally:
        (OUT / "receipt.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        print(case, report["verdict"])


if __name__ == "__main__":
    main()
