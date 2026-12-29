"""Disclosed three-case differential. No app, file or command supplied by a caller."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import time
import zipfile

BASE = Path(__file__).with_name("managed_batch.py")
batch = runpy.run_path(str(BASE))
out, require, sha, command = (batch[k] for k in ("OUT", "require", "sha", "command"))
PROVIDERS = {"enjarify": "bb3ab410602dfb75a8e06cde9a3cfac27867aa611d2e09f1e3a8e1d65adf4aa3",
             "dex2jvm": "6041373e6403cf4f742fd3198b8328c1bcc53b9b"}


def classes(path, case):
    names = {"golden/" + case + ext for ext in (".class", "Memory.class")}
    with zipfile.ZipFile(path) as jar:
        require(len(jar.namelist()) == 2 and set(jar.namelist()) == names, "incomplete class set")
        result = {}
        for name in sorted(names):
            data = jar.read(name)
            require(data[:4] == b"\xca\xfe\xba\xbe" and len(data) >= 8, "class file")
            result[name] = dict(version=int.from_bytes(data[6:8], "big"),
                                sha256=hashlib.sha256(data).hexdigest())
        return result


def read_dex(jar):
    with zipfile.ZipFile(jar) as z:
        require(z.namelist() == ["classes.dex"], "dex set")
        return z.read("classes.dex")


def score(case, inputs, lines, comparison):
    require(len(lines) == len(inputs), "row count")
    ys = [int(s.split()[-1]) for s in lines]
    require(lines == [f"ROW {x} {y}" for x, y in zip(inputs, ys)], "row text")
    return dict(outputs=ys, verdict=batch["classify"]({"stdout": "\n".join(lines), "exit": 0}, comparison))


def trial(case, cmd, inputs):
    results = {}
    sweep = batch["sweep_inputs"](case)
    vectors = {"calls": inputs, "suffix": inputs[3:], "sweep": sweep,
               "reversed": inputs[::-1], "missing": inputs[:-1]}
    for name, xs in vectors.items():
        wanted = batch["expected_rows"](case, inputs if name in ("reversed", "missing") else xs)
        lines = command(*cmd, "golden.Probe", case, *map(str, xs)).splitlines()
        results[name] = score(case, xs, lines, wanted)
        if name == "sweep":
            results[name]["result"] = batch["sweep_result"](case, results[name]["outputs"])
    return results


def validate(case, label, result, inputs, original):
    sweep = batch["sweep_inputs"](case)
    counts = result["sweep"]["result"]
    require(result["sweep"]["outputs"] == original["sweep"][label]["outputs"], "sweep disagrees with ART")
    require(counts == original["sweep"][label]["result"], "first failure or count")
    require((counts["failed_sequences"] > 0) == (label == "mutant"), "insensitive mutation")
    for name, xs in (("calls", inputs), ("sweep", sweep), ("suffix", inputs[3:]),
                     ("reversed", inputs[::-1]), ("missing", inputs[:-1])):
        expected = batch["expected_rows"](case, xs, mutant=label == "mutant")
        require(result[name]["outputs"] == [y for _, y in expected], "translation drift " + name)
        wanted = batch["expected_rows"](case, xs)
        verdict = "UNKNOWN" if name == "missing" else (
            "DIFFERENT" if name == "reversed" or expected != wanted else "MATCH")
        if name == "calls" and label == "mutant":
            require(verdict == "DIFFERENT", "insensitive vector")
        require(result[name]["verdict"] == verdict, "comparison " + name)


def convert(provider, source, jar, sdk, tmp):
    platform = sdk / "platforms/android-35/android.jar"
    if provider == "enjarify":
        modules = tmp / "enjarify/usr/lib/python3/dist-packages"
        require(sha(tmp / "enjarify.deb") == PROVIDERS[provider], "package hash")
        subprocess.run(["python3", "-B", "-s", "-m", "enjarify.main", source.resolve(), "-o", jar.resolve()],
                       cwd=modules, env={"PATH": os.environ["PATH"], "PYTHONNOUSERSITE": "1"},
                       check=True, timeout=45)
    else:
        require(provider == "dex2jvm", "unknown provider")
        java = Path(os.environ["JAVA_HOME_21_X64"]) / "bin/java"
        command(java, "-cp", tmp / "converter", "io.github.kksimp.dex2jvm.Main",
                "--classpath", platform, "--threads", "1", source, jar)


def compare(case, provider, label, old, device, tmp, sdk, row):
    key = provider + "-" + label
    jar = out / (key + ".jar")
    source = out / (label + ".dex")
    row["input"] = sha(source)
    require(row["input"] == old["dex"][label], "input drift")
    start = time.monotonic_ns()
    convert(provider, source, jar, sdk, tmp)
    row["translate_ms"] = (time.monotonic_ns() - start) // 1_000_000
    row["classes"] = classes(jar, case)
    row["jar"] = sha(jar)
    inputs = [x for x, _ in old["expected"]]
    row["host"] = trial(case, ["java", "-Xverify:all", "-cp", f"{out}/driver:{jar}"], inputs)
    target = out / (key + "-art.jar")
    command(sdk / "build-tools/35.0.0/d8", "--release", "--min-api", "26",
            "--lib", sdk / "platforms/android-35/android.jar", "--output", target, jar)
    row["dex"] = hashlib.sha256(read_dex(target)).hexdigest()
    adb, remote = device
    on_device = remote + "/" + key + ".jar"
    command(*adb, "push", target, on_device)
    command(*adb, "shell", "chmod", "444", on_device)
    row["device"] = command(*adb, "shell", "sha256sum", on_device).split()[0]
    require(sha(target) == row["device"], "device identity")
    require(command(*adb, "shell", "sha256sum", remote + "/driver.jar").split()[0] ==
            old["containers"]["driver"], "driver identity")
    cmd = [*adb, "shell", "env", f"CLASSPATH={remote}/driver.jar:{on_device}", "app_process", "/system/bin"]
    row["art"] = trial(case, cmd, inputs)
    require(row["host"] == row["art"], "runtime disagreement")
    validate(case, label, row["art"], inputs, old)
    require(row["input"] == sha(source) and sha(jar) == row["jar"], "pair changed")
    row["status"] = "PRESERVED"


def run(case):
    require(case in batch["STATEFUL"] and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted", "hosted fixture only")
    tmp = Path(os.environ["RUNNER_TEMP"])
    sdk = Path(os.environ["ANDROID_HOME"])
    revision = os.environ["GITHUB_SHA"]
    subprocess.run([sys.executable, "-I", "-B", BASE, case], check=True, timeout=350)
    batch["replay"](out, case, revision)
    old = json.loads((out / "receipt.json").read_bytes())
    require(old["run"] == os.environ["GITHUB_RUN_ID"], "run identity")
    devices = command("adb", "devices").splitlines()[1:]
    require(len(devices) == 1 and devices[0].startswith("emulator-") and
            devices[0].split()[-1] == "device", "one emulator")
    adb = ["adb", "-s", devices[0].split()[0]]
    remote = "/data/local/tmp/batch-" + str(int(old["run"]))
    props = ["ro.build.version.sdk", "ro.product.cpu.abi", "ro.kernel.qemu", "ro.build.fingerprint"]
    require([command(*adb, "shell", "getprop", p) for p in props] == old["profile"], "profile")
    dexdump = sdk / "build-tools/35.0.0/dexdump"
    result = dict(revision=revision, run=old["run"], case=case, providers=PROVIDERS,
                  baseline=sha(out / "receipt.json"), dexdump=sha(dexdump), listings={}, attempts={},
                  python=sys.version.split()[0], jdk21=command(Path(os.environ["JAVA_HOME_21_X64"]) / "bin/javac",
                                                              "-version"))
    def save():
        (out / "translation.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    for label in ("original", "recovered", "mutant"):
        source = out / (label + ".dex")
        source.write_bytes(read_dex(out / (label + ".jar")))
        require(sha(source) == old["dex"][label], "DEX digest")
        result["listings"][label] = command(dexdump, "-d", source)
    save()
    for provider in PROVIDERS:
        for label in ("original", "mutant"):
            key = provider + "-" + label
            row = result["attempts"][key] = dict(status="UNKNOWN")
            try:
                compare(case, provider, label, old, (adb, remote), tmp, sdk, row)
            except (OSError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
                row["error"] = type(exc).__name__
                print(key, str(exc)[:280], flush=True)
            save()
    batch["replay"](out, case, revision)
    require(sha(out / "receipt.json") == result["baseline"], "baseline changed")
    require(all(v["status"] == "PRESERVED" for v in result["attempts"].values()), "incomplete trial")


if __name__ == "__main__":
    run(sys.argv[1])
