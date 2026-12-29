"""Differential replay for source-owned compiler pairs. No arbitrary targets."""
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import time
import zipfile

prior = runpy.run_path(str(Path(__file__).with_name("source_check.py")))
batch, sha, command, require = (prior[k] for k in ("batch", "sha", "command", "require"))
tools = prior["translation"]
DX = "9b13bc80bf86f193f8de9c959f52a8ff83fc85a1cc552f5126f1140da9b85a36"
ECJ = "97c566b120009c203a2fc8b291f4a9adbc171cf1ccb70f06f6b4e1828c00ce8e"
JADX = "545ea2be9c242511bc145755cf4bda2485ade42966e096f8b4d3da2a230e8974"
ROOT = Path("out/compiler")


def instructions(dump):
    """Keep instructions, registers, relative targets and symbolic references per method."""
    methods = {}
    method = None
    for line in dump.splitlines():
        if "|" not in line:
            continue
        data = line.split("|", 1)[1].strip()
        head = re.fullmatch(r"\[[0-9a-f]+\] (golden\..+)", data)
        if head:
            method = head[1]
            require(method not in methods, "repeated method")
            methods[method] = []
        else:
            require(method and re.fullmatch(r"[0-9a-f]+: .+", data), "unparsed instruction")
            methods[method].append(data.split(" // ", 1)[0])
    require(methods and all(methods.values()), "missing instructions")
    return methods


def vectors(case):
    return {"sweep": batch["sweep_inputs"](case), "fresh": prior["WITNESS"][case]}


def reference(case, label):
    require(label in ("original", "mutant"), "label")
    return {key: [y for _, y in batch["expected_rows"](case, xs, mutant=label == "mutant")]
            for key, xs in vectors(case).items()}


def sample(case, prefix):
    results = {}
    for key, xs in vectors(case).items():
        lines = command(*prefix, "golden.Probe", case, *map(str, xs)).splitlines()
        results[key] = tools["score"](case, xs, lines, batch["expected_rows"](case, xs))["outputs"]
    return results


def assess(case, label, host, art):
    require(host == art, "VM disagreement")
    expect = reference(case, label)
    require(set(host) == set(expect) and all(len(host[k]) == len(expect[k]) and
            all(type(y) is int for y in host[k]) for k in host), "incomplete observations")
    mismatches = [i for i, (x, y) in enumerate(zip(host["sweep"], expect["sweep"])) if x != y]
    offset = failures = 0
    for seq in batch["sequences"]():
        stop = offset + len(seq) + 1
        failures += host["sweep"][offset:stop] != expect["sweep"][offset:stop]
        offset = stop
    require(offset == len(host["sweep"]), "sequence partition")
    return dict(status="PRESERVED" if host == expect else "DIFFERENT",
                failed_sequences=failures, first_wrong_row=next(iter(mismatches), None),
                fresh_match=host["fresh"] == expect["fresh"])


def build(stage, sources, compiler, env, key):
    sdk, temp, adb, remote = env
    classes = stage / "classes"
    before = {p.name: sha(p) for p in sources}
    if compiler == "dx":
        require(key in ("original-dx", "mutant-dx"), "dx scope")
        shutil.copytree(ROOT / key.replace("-dx", "-javac") / "classes", classes)
    else:
        require(compiler in ("javac", "ecj"), "front end")
        classes.mkdir()
        cmd = ["java", "-jar", temp / "ecj.jar"] if compiler == "ecj" else ["javac"]
        command(*cmd, "--release", "8", "-g:none", "-proc:none", "-classpath", classes,
                "-d", classes, *sources)
    bytecode = [classes / "golden" / (p.stem + ".class") for p in sources]
    require(set(classes.rglob("*.class")) == set(bytecode), "class set")
    payload = stage / "payload.jar"
    dex = stage / "input.dex"
    if compiler == "dx":
        command("java", "-cp", temp / "dx.jar", "com.android.dx.command.Main", "--dex",
                "--min-sdk-version=26", "--positions=none", "--no-locals", f"--output={dex}", classes)
        with zipfile.ZipFile(payload, "w") as archive:
            archive.write(dex, "classes.dex")
        require(tools["read_dex"](payload) == dex.read_bytes(), "dx container")
    else:
        command(sdk / "build-tools/35.0.0/d8", "--release", "--min-api", "26",
                "--lib", sdk / "platforms/android-35/android.jar", "--output", payload, *bytecode)
        dex.write_bytes(tools["read_dex"](payload))
    dest = f"{remote}/{key}.jar"
    command(*adb, "push", payload, dest)
    command(*adb, "shell", "chmod", "444", dest)
    require(command(*adb, "shell", "sha256sum", dest).split()[0] == sha(payload), "device mismatch")
    require(before == {p.name: sha(p) for p in sources}, "source drift")
    return dict(compiler="javac" if compiler == "dx" else compiler,
                backend="dx" if compiler == "dx" else "d8", sources=before, classes={p.name: sha(p) for p in bytecode},
                dex=sha(dex), device=sha(payload))


def experiment(case, label, env, doc, stage, key, compiler, source_dex=None):
    sdk, temp, adb, remote = env
    row = doc["attempts"][key] = dict(stage="input", status="UNKNOWN")
    start = time.monotonic()
    stage.mkdir()
    names = [case + ".java", case + "Memory.java"]
    try:
        if source_dex is None:
            sources = [batch["GOLDENS"] / n for n in names]
            if label == "mutant":
                a, b = batch["MUTATIONS"][case]
                text = sources[0].read_text()
                require(text.count(a) == 1, "mutation")
                sources[0] = stage / names[0]
                sources[0].write_text(text.replace(a, b))
        else:
            dex, digest, provider = source_dex
            row.update(stage="decode", input=digest)
            require(sha(dex) == digest, "DEX identity")
            base = stage / "raw"
            if provider == "ddc":
                command(temp / "ddc", "-t", "1", "-o", base, dex)
            else:
                require(provider == "jadx", "provider")
                command(temp / "jadx/bin/jadx", "--no-res", "-d", base, dex)
                base /= "sources"
            sources = [base / "golden" / n for n in names]
            require(sha(dex) == digest and set(base.rglob("*.java")) == set(sources), "source set")
            require(all(p.resolve().parent == stage.resolve() / p.relative_to(stage).parent
                        and not p.is_symlink() and p.is_file() and p.stat().st_size < 16384
                        for p in sources), "source bounds")
            row["raw"] = {p.name: p.read_text() for p in sources}
        row["stage"] = "compile"
        row.update(build(stage, sources, compiler, env, key))
        row["stage"] = "inventory"
        dump = command(sdk / "build-tools/35.0.0/dexdump", "-d", stage / "input.dex")
        row["instructions"] = instructions(dump)
        require(f"golden.{case}Memory.step:(I)I" in row["instructions"] and
                f"golden.{case}.value:(I)I" in row["instructions"], "incomplete DEX")
        row["stage"] = "host"
        row["host"] = sample(case, ["java", "-Xverify:all", "-cp", f"{ROOT}/classes:{stage}/classes"])
        row["stage"] = "ART"
        require(command(*adb, "shell", "sha256sum", remote + "/driver.jar").split()[0] ==
                doc["driver"]["device"], "driver changed")
        row["art"] = sample(case, [*adb, "shell", "env", f"CLASSPATH={remote}/driver.jar:{remote}/{key}.jar",
                                  "app_process", "/system/bin"])
        row["stage"] = "score"
        row.update(assess(case, label, row["host"], row["art"]))
    except (OSError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        row["error"] = type(exc).__name__ + " " + str(exc)[:180]
    row["elapsed_ms"] = round((time.monotonic() - start) * 1000)
    print(key, row["status"], row.get("error", row.get("failed_sequences")), flush=True)
    (ROOT / "compiler.json").write_text(json.dumps(doc, sort_keys=True) + "\n")
    return row


def same_input(first, second):
    require(first["compiler"] == second["compiler"] == "javac" and
            first["backend"] == "d8" and second["backend"] == "dx" and
            first["classes"] == second["classes"] and first["sources"] == second["sources"],
            "class or source drift")


def main(case):
    require(case in prior["WITNESS"] and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted", "hosted only")
    run = os.environ["GITHUB_RUN_ID"]
    devices = command("adb", "devices").splitlines()[1:]
    require(len(devices) == 1 and devices[0].startswith("emulator-") and
            devices[0].split()[-1] == "device", "one emulator")
    adb = ["adb", "-s", devices[0].split()[0]]
    remote = "/data/local/tmp/compiler-" + str(int(run))
    command(*adb, "shell", "mkdir", remote)
    props = ["ro.build.version.sdk", "ro.product.cpu.abi", "ro.kernel.qemu", "ro.build.fingerprint"]
    profile = [command(*adb, "shell", "getprop", p) for p in props]
    require(profile[:3] == ["35", "x86_64", "1"], "runtime")
    sdk, temp = Path(os.environ["ANDROID_HOME"]), Path(os.environ["RUNNER_TEMP"])
    env = sdk, temp, adb, remote
    pins = {"ddc": prior["PIN"], "ecj.jar": ECJ, "dx.jar": DX, "jadx.zip": JADX}
    require(all(sha(temp / k) == v for k, v in pins.items()), "package pin")
    ROOT.mkdir(parents=True)
    driver = build(ROOT, [batch["GOLDENS"] / "Probe.java"], "javac", env, "driver")
    kit = sdk / "build-tools/35.0.0"
    doc = dict(run=run, revision=os.environ["GITHUB_SHA"], case=case, driver=driver, pins=pins,
               profile=profile, javac=command("javac", "-version"), d8=command(kit / "d8", "--version"),
               dexdump=sha(kit / "dexdump"), inputs=vectors(case), attempts={}, unique_inputs={})
    for label in ("original", "mutant"):
        seen = doc["unique_inputs"][label] = {}
        for compiler in ("javac", "ecj", "dx"):
            key = f"{label}-{compiler}"
            stage = ROOT / key
            row = experiment(case, label, env, doc, stage, key, compiler)
            require(row["status"] == "PRESERVED", "unverified reference")
            if compiler == "dx":
                same_input(doc["attempts"][label + "-javac"], row)
            if row["dex"] in seen:
                continue
            seen[row["dex"]] = compiler
            for provider in ("ddc", "jadx"):
                name = key + "-" + provider
                experiment(case, label, env, doc, ROOT / name, name, "javac",
                           (stage / "input.dex", row["dex"], provider))
    require(all(row["status"] != "UNKNOWN" for row in doc["attempts"].values()), "incomplete evidence")
    require(set(doc["unique_inputs"]["original"]).isdisjoint(doc["unique_inputs"]["mutant"]),
            "insensitive mutation")


if __name__ == "__main__":
    main(sys.argv[1])
