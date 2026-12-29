"""Run one predeclared arithmetic DEX pair, with no supplied app or source edits."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import time
import zipfile

translation = runpy.run_path(str(Path(__file__).with_name("managed_translation.py")))
batch, out, command, sha, require = (translation[k] for k in ("batch", "out", "command", "sha", "require"))
PIN = "81b912dcf355b3fb7c44fee8bf0510710a5dc0ce982f7abf28917bdfdf6a0f37"
WITNESS = {"Ledger": [1, 0], "Peak": [1, -1], "Series": [1, 1]}


def fresh(case, cmd):
    xs = WITNESS[case]
    lines = command(*cmd, "golden.Probe", case, *map(str, xs)).splitlines()
    return translation["score"](case, xs, lines, batch["expected_rows"](case, xs))


def compare(case, label, old, device, row):
    sdk = Path(os.environ["ANDROID_HOME"])
    platform = sdk / "platforms/android-35/android.jar"
    tool = Path(os.environ["RUNNER_TEMP"]) / "ddc"
    require(sha(tool) == PIN, "release digest")
    stage = out / ("ddc-" + label)
    stage.mkdir()
    dex = stage / "input.dex"
    dex.write_bytes(translation["read_dex"](out / (label + ".jar")))
    row["input"] = sha(dex)
    require(row["input"] == old["dex"][label], "DEX mismatch")
    row["stage"] = "decompile"
    start = time.monotonic_ns()
    command(tool, "-t", "1", "-o", stage / "raw", dex)
    row["decompile_ms"] = (time.monotonic_ns() - start) // 1_000_000
    row["stage"] = "source inventory"
    names = [case, case + "Memory"]
    sources = [stage / "raw/golden" / (name + ".java") for name in names]
    require(set((stage / "raw").rglob("*.java")) == set(sources), "class set")
    require(all(p.is_file() and not p.is_symlink() and p.stat().st_size < 16384 and
                p.resolve().parent == stage.resolve() / "raw/golden" for p in sources), "source bounds")
    row["raw"] = {p.name: p.read_text() for p in sources}
    row["stage"] = "javac"
    classes = stage / "classes"
    classes.mkdir()
    command("javac", "--release", "8", "-g:none", "-proc:none", "-classpath", classes,
            "-d", classes, *sources)
    bytecode = [classes / "golden" / (name + ".class") for name in names]
    require(set(classes.rglob("*.class")) == set(bytecode), "unexpected classes")
    row["classes"] = {p.name: sha(p) for p in bytecode}
    xs = [x for x, _ in old["expected"]]
    row["stage"] = "host"
    host = ["java", "-Xverify:all", "-cp", f"{out}/driver:{classes}"]
    row["host"] = translation["trial"](case, host, xs)
    row["host_witness"] = fresh(case, host)
    row["stage"] = "D8"
    jar = stage / "payload.jar"
    command(sdk / "build-tools/35.0.0/d8", "--release", "--min-api", "26",
            "--lib", platform, "--output", jar, *bytecode)
    row["dex"] = hashlib.sha256(translation["read_dex"](jar)).hexdigest()
    adb, remote = device
    row["stage"] = "device"
    dest = f"{remote}/ddc-{label}.jar"
    command(*adb, "push", jar, dest)
    command(*adb, "shell", "chmod", "444", dest)
    row["device"] = command(*adb, "shell", "sha256sum", dest).split()[0]
    require(row["device"] == sha(jar) and sha(dex) == row["input"], "identity")
    require(command(*adb, "shell", "sha256sum", remote + "/driver.jar").split()[0] ==
            old["containers"]["driver"], "driver changed")
    art = [*adb, "shell", "env", f"CLASSPATH={remote}/driver.jar:{dest}", "app_process", "/system/bin"]
    row["stage"] = "ART"
    row["art"] = translation["trial"](case, art, xs)
    row["art_witness"] = fresh(case, art)
    row["stage"] = "comparison"
    require(row["host"] == row["art"] and row["host_witness"] == row["art_witness"], "VM disagreement")
    witness = row["art_witness"]
    expected = batch["expected_rows"](case, WITNESS[case], mutant=label == "mutant")
    require(witness["outputs"] == [y for _, y in expected], "fresh witness")
    require(witness["verdict"] == ("DIFFERENT" if label == "mutant" else "MATCH"), "insensitive")
    translation["validate"](case, label, row["art"], xs, old)
    row["status"] = "PRESERVED"


def run(case):
    require(case in WITNESS and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted", "hosted only")
    revision = os.environ["GITHUB_SHA"]
    subprocess.run([sys.executable, "-I", "-B", translation["BASE"], case], check=True, timeout=350)
    batch["replay"](out, case, revision)
    old = json.loads((out / "receipt.json").read_bytes())
    require(old["run"] == os.environ["GITHUB_RUN_ID"], "run")
    devices = command("adb", "devices").splitlines()[1:]
    require(len(devices) == 1 and devices[0].startswith("emulator-") and
            devices[0].split()[-1] == "device", "one emulator")
    adb = ["adb", "-s", devices[0].split()[0]]
    remote = "/data/local/tmp/batch-" + str(int(old["run"]))
    props = ["ro.build.version.sdk", "ro.product.cpu.abi", "ro.kernel.qemu", "ro.build.fingerprint"]
    require([command(*adb, "shell", "getprop", p) for p in props] == old["profile"], "profile")
    result = dict(revision=revision, run=old["run"], case=case, pin=PIN, baseline=sha(out / "receipt.json"),
                  witness=WITNESS[case], attempts={})
    for label in ("original", "mutant"):
        row = result["attempts"][label] = dict(status="UNKNOWN", stage="input")
        try:
            compare(case, label, old, (adb, remote), row)
        except (OSError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
            if row["stage"] == "comparison":
                row["status"] = "DIFFERENT"
            row["error"] = type(exc).__name__
            print(label, row["stage"], str(exc)[:240], flush=True)
        (out / "source-check.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    batch["replay"](out, case, revision)
    require(result["baseline"] == sha(out / "receipt.json"), "baseline changed")
    require(all(v["status"] == "PRESERVED" for v in result["attempts"].values()), "incomplete trial")


if __name__ == "__main__":
    run(sys.argv[1])
