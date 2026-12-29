"""A within-suite transfer check for public arithmetic classes only."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import zipfile

prior = runpy.run_path(str(Path(__file__).with_name("source_check.py")))
batch, command, sha, require = (prior[k] for k in ("batch", "command", "sha", "require"))
tools = prior["translation"]
groups = {"basic": ["Month", "Streak", "Fare"], "limits": ["Clock", "Bins", "Clamp"],
          "flow": ["Ticket", "Turns", "Ratio"]}
seed = "1" * 32
# Public managed batch 52258888283, DEX members only.
pins = {
    "Bins": {
        "mutant": "9e3d914ab1561b106cd027fdbf732898f397931a8c381d9c923dccfb33e10c8c",
        "original": "a7d50446c918b0d045cb141f8d350daa3cb974630f05efda3afb59799e3303dc"
    },
    "Clamp": {
        "mutant": "a00bca492b4ddd9edaa8873511a38cb084067686e5aae0c1f1231b7f72526da8",
        "original": "977702b28b30d5607c1ca0985d7bed92229de4b73bb9e6907ad4f52bbd330fb4"
    },
    "Clock": {
        "mutant": "b5b2fb1ae04360e6fc228bb454626f2498a652b0d01d4f706d2e58de7ce00487",
        "original": "8f24bb8e9e53dc96dce8a2214b3b1b59a60c2168f36c4283234e099e42d3c171"
    },
    "Fare": {
        "original": "3b987ba4e9832846a1488bf33a1410e6b650401039cac2a7e79f5ca4aa8c1303"
    },
    "Month": {
        "original": "2765ae865a166e4c43d9cd8b72ae444ced9fdd4bbd81e5bad400ac14a7856fc8"
    },
    "Ratio": {
        "mutant": "a42ea8770de48fff0bf9343082f6281a09db54940c20ce6e90690362c6ed88c0",
        "original": "6f8698f76533152e3b016e5b1a443635eaff8ae8583d892fba175e2a650c2a18"
    },
    "Streak": {
        "original": "df5b979c2f18644a765b88310262faa38deb9d200229479ceb0aba4472fe2a5c"
    },
    "Ticket": {
        "mutant": "9324fcd36fc3a2cbeaefb55bcd6686fe04815b19ccc14bbbed1a5880296cd25c",
        "original": "32c72fc5187ed8b468d6cda7b23fc6dc6b3335f36dcbdc2e20d0e9d05631a6fb"
    },
    "Turns": {
        "mutant": "c0624e4f54ce31644f9af467642aff2a8546d09a4452ceea00a540fe1704f31a",
        "original": "7796ff9de2f79a382f38527ddf94cd2de0c0bccbe548f840f7325d305bb7eb39"
    }
}
root = Path("out/transfer")


def compile_one(case, path, src, device, key):
    sdk, adb, remote = device
    classes = path / "classes"
    classes.mkdir()
    command("javac", "--release", "8", "-g:none", "-proc:none", "-classpath", classes,
            "-d", classes, src)
    target = classes / "golden" / (case + ".class")
    require(list(classes.rglob("*.class")) == [target], "class set")
    payload = path / "payload.jar"
    command(sdk / "build-tools/35.0.0/d8", "--release", "--min-api", "26",
            "--lib", sdk / "platforms/android-35/android.jar", "--output", payload, target)
    dex = path / "input.dex"
    dex.write_bytes(tools["read_dex"](payload))
    dest = f"{remote}/{key}.jar"
    command(*adb, "push", payload, dest)
    command(*adb, "shell", "chmod", "444", dest)
    device_hash = command(*adb, "shell", "sha256sum", dest).split()[0]
    require(device_hash == sha(payload), "device mismatch")
    return dict(dex=sha(dex), source=sha(src), bytecode=sha(target), device=device_hash)


def sample(case, cmd, inputs):
    results = {}
    reference = batch["expected_rows"](case, inputs)
    for name, xs in (("calls", inputs), ("reversed", inputs[::-1]), ("missing", inputs[:-1])):
        text = command(*cmd, "golden.Probe", case, *map(str, xs))
        results[name] = tools["score"](case, xs, text.splitlines(), reference)
    return results


def validate(case, label, inputs, observations):
    require(observations["host"] == observations["art"], "runtime disagreement")
    for name, xs in (("calls", inputs), ("reversed", inputs[::-1]), ("missing", inputs[:-1])):
        record = observations["host"][name]
        expected = batch["expected_rows"](case, xs, mutant=label == "mutant")
        require(record["outputs"] == [y for _, y in expected], "changed values")
        status = "UNKNOWN" if name == "missing" else (
            "MATCH" if name == "calls" and label == "original" else "DIFFERENT")
        require(record["verdict"] == status, "insensitive control")


def compare(case, label, device, driver_hash, row):
    sdk, adb, remote = device
    stage = root / (case + "-" + label)
    stage.mkdir()
    source = batch["GOLDENS"] / (case + ".java")
    if label == "mutant":
        a, b = batch["MUTATIONS"][case]
        text = source.read_text()
        require(text.count(a) == 1, "mutation")
        source = stage / source.name
        source.write_text(text.replace(a, b))
    xs = batch["trial_inputs"](case, seed)
    row["inputs"] = xs
    for side in ("base", "export"):
        key = f"{case}-{label}-{side}"
        path = stage / side
        path.mkdir()
        if side == "export":
            row["stage"] = "decompile"
            tool = Path(os.environ["RUNNER_TEMP"]) / "ddc"
            require(sha(tool) == prior["PIN"], "tool identity")
            dex = stage / "base/input.dex"
            command(tool, "-t", "1", "-o", path / "java", dex)
            source = path / "java/golden" / (case + ".java")
            require(list((path / "java").rglob("*.java")) == [source] and source.is_file() and
                    source.resolve().parent == path.resolve() / "java/golden" and
                    not source.is_symlink() and source.stat().st_size < 16384, "source set")
            row["raw"] = source.read_text()
            require(sha(dex) == pins[case][label], "changed input")
        row["stage"] = side + "-build"
        entry = row[side] = compile_one(case, path, source, device, key)
        if side == "base":
            require(entry["dex"] == pins[case][label], "baseline identity")
        require(command(*adb, "shell", "sha256sum", remote + "/driver.jar").split()[0] ==
                driver_hash, "driver")
        row["stage"] = side + "-execution"
        host = ["java", "-Xverify:all", "-cp", f"{root}/classes:{path}/classes"]
        art = [*adb, "shell", "env", f"CLASSPATH={remote}/driver.jar:{remote}/{key}.jar",
               "app_process", "/system/bin"]
        entry["host"] = sample(case, host, xs)
        entry["art"] = sample(case, art, xs)
        row["stage"] = side + "-comparison"
        validate(case, label, xs, entry)
    row["status"] = "PRESERVED"


def main(group):
    require(group in groups and os.environ.get("GITHUB_ACTIONS") == "true" and
            os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted", "hosted only")
    run = os.environ["GITHUB_RUN_ID"]
    devices = command("adb", "devices").splitlines()[1:]
    require(len(devices) == 1 and devices[0].startswith("emulator-") and
            devices[0].split()[-1] == "device", "one emulator")
    adb = ["adb", "-s", devices[0].split()[0]]
    remote = "/data/local/tmp/transfer-" + str(int(run))
    command(*adb, "shell", "mkdir", remote)
    props = ["ro.build.version.sdk", "ro.product.cpu.abi", "ro.kernel.qemu", "ro.build.fingerprint"]
    profile = [command(*adb, "shell", "getprop", p) for p in props]
    require(profile[:3] == ["35", "x86_64", "1"], "runtime")
    sdk = Path(os.environ["ANDROID_HOME"])
    device = sdk, adb, remote
    root.mkdir(parents=True)
    driver = compile_one("Probe", root, batch["GOLDENS"] / "Probe.java", device, "driver")
    doc = dict(run=run, revision=os.environ["GITHUB_SHA"], group=group, driver=driver, seed=seed,
               javac=command("javac", "-version"), d8=command(sdk / "build-tools/35.0.0/d8", "--version"),
               pin=prior["PIN"], profile=profile, attempts={})
    for case in groups[group]:
        for label in pins[case]:
            row = doc["attempts"][case + "-" + label] = dict(stage="input", status="UNKNOWN")
            try:
                compare(case, label, device, driver["device"], row)
            except (OSError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
                if row["stage"] == "export-comparison":
                    row["status"] = "DIFFERENT"
                row["error"] = type(exc).__name__
                print(case, label, row["stage"], str(exc)[:180], flush=True)
            (root / "transfer.json").write_text(json.dumps(doc, sort_keys=True, indent=2) + "\n")
    require(all(x["status"] == "PRESERVED" for x in doc["attempts"].values()), "incomplete comparison")


if __name__ == "__main__":
    main(sys.argv[1])
