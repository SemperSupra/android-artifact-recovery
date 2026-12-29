"""Paired raw decompiler observation on our public fixtures. Keep the old replay intact."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import zipfile

BASE = Path(__file__).with_name("managed_batch.py")
batch = runpy.run_path(str(BASE))
require, sha, command = (batch[k] for k in ("require", "sha", "command"))
out = batch["OUT"]


def compile_trial(case, stage, tmp):
    platform = Path(os.environ["ANDROID_HOME"]) / "platforms/android-35/android.jar"
    d8 = platform.parents[2] / "build-tools/35.0.0/d8"
    jadx = tmp / "trial/bin/jadx"
    require(command(jadx, "--version") == "1.5.7", "trial version")
    command(jadx, "--no-res", "-d", stage / "decoded", out / "original.dex")
    src = stage / "decoded/sources/golden"
    files = [src / (case + ".java")]
    if case in batch["STATEFUL"]:
        files.append(src / (case + "Memory.java"))
    hashes = {p.name: sha(p) for p in files}
    classes = stage / "classes"
    classes.mkdir()
    command("javac", "--release", "8", "-g:none", "-proc:none", "-classpath", classes,
            "-d", classes, *files)
    code = [classes / "golden" / (f.stem + ".class") for f in files]
    require(set(classes.rglob("*.class")) == set(code), "class drift")
    jar = stage / "trial.jar"
    command(d8, "--release", "--min-api", "26", "--lib", platform, "--output", jar, *code)
    with zipfile.ZipFile(jar) as z:
        require(z.namelist() == ["classes.dex"], "dex set")
        dex = hashlib.sha256(z.read("classes.dex")).hexdigest()
    return jar, dict(java=hashes, dex=dex, container=sha(jar))


def run(case):
    require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted", "hosted only")
    tmp = Path(os.environ["RUNNER_TEMP"])
    subprocess.run([sys.executable, "-I", "-B", BASE, case], check=True)
    revision = os.environ["GITHUB_SHA"]
    batch["replay"](out, case, revision)
    old = json.loads((out / "receipt.json").read_bytes())
    require(old["run"] == os.environ["GITHUB_RUN_ID"] and old["tools"]["jadx"] == "1.5.6", "identity")
    require(sha(out / "original.dex") == old["dex"]["original"], "input mismatch")
    stage = out / "paired"
    stage.mkdir()
    jar, trial = compile_trial(case, stage, tmp)
    trial.update(case=case, run=old["run"], revision=revision, original=old["dex"]["original"],
                 baseline_zip=sha(tmp / "jadx.zip"), trial_zip=sha(tmp / "trial.zip"),
                 expected=old["expected"], runs={})
    require(sha(out / "original.dex") == trial["original"], "input changed")
    devices = command("adb", "devices").splitlines()[1:]
    require(len(devices) == 1 and devices[0].startswith("emulator-")
            and devices[0].split()[-1] == "device", "one emulator")
    adb = ["adb", "-s", devices[0].split()[0], "shell"]
    profile = [command(*adb, "getprop", key) for key in
               ("ro.build.version.sdk", "ro.product.cpu.abi", "ro.kernel.qemu", "ro.build.fingerprint")]
    require(profile == old["profile"], "runtime changed")
    remote = "/data/local/tmp/batch-" + str(int(old["run"]))
    target = remote + "/trial.jar"
    command(*adb[:-1], "push", jar, target)
    command(*adb, "chmod", "444", target)
    for name, digest in (("driver", old["containers"]["driver"]), ("trial", trial["container"])):
        require(command(*adb, "sha256sum", remote + "/" + name + ".jar").split()[0] == digest,
                "device hash")
    inputs = batch["trial_inputs"](case, old.get("seed"))
    host = ["java", "-cp", f"{out}/driver:{stage}/classes"]
    art = [*adb, "env", f"CLASSPATH={remote}/driver.jar:{target}", "app_process", "/system/bin"]
    observe = batch["observe"]
    for vm, cmd in (("host", host), ("art", art)):
        observe(trial, vm, cmd, inputs)
        if case in batch["STATEFUL"]:
            observe(trial, vm + "-reset", cmd, inputs[batch["RESET_AT"]:])
    observe(trial, "contrast", art, inputs[::-1])
    observe(trial, "missing", art, inputs[:-1])
    if case in batch["STATEFUL"]:
        def sample(values):
            raw = command(*art, "golden.Probe", case, *map(str, values)).splitlines()
            ys = [int(s.split()[-1]) for s in raw]
            require(len(ys) == len(values) and raw == [f"ROW {x} {y}" for x, y in zip(values, ys)], "sweep")
            return ys
        outputs = sample(batch["sweep_inputs"](case))
        score = batch["sweep_result"](case, outputs)
        trial["sweep"] = dict(outputs=outputs, result=score)
        if score["first"]:
            fresh = sample(score["first"]["inputs"])
            trial["sweep"]["fresh"] = fresh
            require(fresh[-1] == score["first"]["observed"], "irreproducible difference")
    (out / "trial.json").write_text(json.dumps(trial, sort_keys=True, indent=2) + "\n")
    runs = trial["runs"]
    require(runs["contrast"]["verdict"] == "DIFFERENT" and runs["missing"]["verdict"] == "UNKNOWN"
            and runs["missing"]["exit"] == 0 and len(runs["missing"]["stdout"].splitlines()) == len(inputs)-1,
            "control failure")
    for vm in ("host", "art"):
        require(runs[vm]["verdict"] in ("DIFFERENT", "MATCH"), "incomplete trial")
    print(case, old["verdict"], runs["host"]["verdict"], runs["art"]["verdict"],
          trial.get("sweep", {}).get("result"))


if __name__ == "__main__":
    run(sys.argv[1])
