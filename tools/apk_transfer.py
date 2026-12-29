"""Application-class compile probe for two fixed release builds. Never accepts an APK path."""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import zipfile

OUT = Path("out/apk-transfer")
HARNESS = Path("tests/fixtures/GoldenFingerprintHarness.java")
CASES = {
    "kotlin-dex": ("77ac9bb8e916bf53c68cc73748566700c5f659f3d2d991371696ab44c994c3e1",
                   "kotlin", ["GoldenRecordFingerprint"]),
    "jni-native": ("26161df3ba1e82c7357fcf83852c2189fe4dd7ef3d60dae2fae71fe55e20f7c7",
                   "jni", ["NativePayloadStats", "PayloadStats"]),
}
PINS = {"ddc": "81b912dcf355b3fb7c44fee8bf0510710a5dc0ce982f7abf28917bdfdf6a0f37",
        "jadx.zip": "545ea2be9c242511bc145755cf4bda2485ade42966e096f8b4d3da2a230e8974"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*cmd):
    return subprocess.run(cmd, capture_output=True, timeout=180, text=True, errors="replace")


def diagnostics(process):
    codes = re.findall(r"\bcompiler\.err\.[\w.-]+", process.stderr)
    return dict(exit=process.returncode, error_keys=codes[:20], error_count=len(codes),
                stderr_sha256=hashlib.sha256(process.stderr.encode()).hexdigest())


def invoke(classes, libs, dest):
    dest.mkdir()
    cp = os.pathsep.join(map(str, [classes, *libs]))
    compile_result = run("javac", "-proc:none", "-XDrawDiagnostics", "-classpath", cp, "-d", dest, HARNESS)
    if compile_result.returncode:
        return {"stage": "harness-compile", **diagnostics(compile_result)}
    trial = run("java", "-Xverify:all", "-cp", str(dest) + os.pathsep + cp, "GoldenFingerprintHarness")
    require(len(trial.stdout) < 4096, "oversize output")
    return dict(stage="execution", exit=trial.returncode, stdout=trial.stdout)


def compare(original, result):
    if original is None or result.get("stage") != "execution" or result["exit"] != 0:
        return "UNKNOWN"
    return "MATCH" if result["stdout"] == original else "DIFFERENT"


def reader_state(name, result):
    if result.returncode == 0:
        return "COMPLETED", None
    counts = re.findall(r"finished with errors, count:\s*(\d+)", result.stdout + "\n" + result.stderr)
    require(name == "jadx" and result.returncode == 3 and len(counts) == 1 and int(counts[0]) > 0,
            f"{name} incomplete, exit {result.returncode}")
    return "PARTIAL", int(counts[0])


def repeated(text):
    names = re.findall(r"\bpublic\s+(?:final\s+)?[\w.$]+\s+(get\w+)\s*\(\s*\)\s*\{", text)
    return {k: v for k, v in Counter(names).items() if v > 1}


def decode(doc, provider, dex, libs, tmp):
    stage = OUT / provider
    stage.mkdir()
    source = stage / "source"
    begin = time.monotonic()
    if provider == "ddc":
        process = run(tmp / "ddc", "-t", "2", "-o", source, dex)
    else:
        process = run(tmp / "jadx/bin/jadx", "--no-res", "--no-imports", "--show-bad-code",
                      "-d", source, dex)
        source /= "sources"
    require(sha(dex) == doc["dex"], "DEX changed during read")
    state, count = reader_state(provider, process)
    row = dict(reader_exit=process.returncode, reader_state=state, reported_errors=count,
               reader_ms=round((time.monotonic()-begin)*1000),
               behavior="UNKNOWN", compilation="UNKNOWN", source_count=len(list(source.rglob("*.java"))))
    require(row["source_count"] > 0, "no output")
    _, package, names = CASES[doc["case"]]
    parent = source / "org/sempersupra/aar/golden" / package
    sources = [parent / (name + ".java") for name in names]
    row["missing"] = [p.name for p in sources if not p.is_file()]
    if row["missing"]:
        return row
    require(all(p.resolve().parent == parent.absolute() and not p.is_symlink() and
                0 < p.stat().st_size < 131072 for p in sources), "file bounds")
    row["sources"] = {p.name: sha(p) for p in sources}
    row["repeated_getters"] = {p.name: repeated(p.read_text(encoding="utf-8")) for p in sources}
    classes = stage / "classes"
    classes.mkdir()
    result = run("javac", "-proc:none", "-XDrawDiagnostics", "-classpath", os.pathsep.join(map(str, libs)),
                 "-sourcepath", classes, "-d", classes, *sources)
    row["javac"] = diagnostics(result)
    if result.returncode:
        require(result.returncode == 1 and row["javac"]["error_count"] > 0, "compiler infrastructure")
        row["compilation"] = "FAILED"
        return row
    row["classes"] = {p.relative_to(classes).as_posix(): sha(p) for p in classes.rglob("*.class")}
    require(all("org/sempersupra/aar/golden/" + package + "/" + name + ".class" in row["classes"]
                for name in names), "no application classes")
    row["compilation"] = "COMPILED"
    if doc["case"] == "kotlin-dex":
        row["harness"] = invoke(classes, libs, stage / "harness")
        row["behavior"] = compare(doc["oracle"]["stdout"], row["harness"])
    return row


def main(case):
    require(case in CASES and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted", "hosted only")
    tmp = Path(os.environ["RUNNER_TEMP"])
    require(all(sha(tmp / k) == v for k, v in PINS.items()), "pin")
    build = Path("goldens") / case / "app/build"
    apk, = (build / "outputs/apk/release").glob("*.apk")
    OUT.mkdir(parents=True)
    dex = OUT / "classes.dex"
    with zipfile.ZipFile(apk) as z:
        require([k for k in z.namelist() if k.endswith(".dex")] == ["classes.dex"], "dex set")
        dex.write_bytes(z.read("classes.dex"))
    require(sha(dex) == CASES[case][0], "changed input")
    cache = Path.home() / ".gradle/caches/modules-2/files-2.1"
    stdlib, = (cache / "org.jetbrains.kotlin/kotlin-stdlib").rglob("kotlin-stdlib-2.0.21.jar")
    annotation = sorted((cache / "org.jetbrains/annotations").glob("*/*/annotations-*.jar"))
    libs = [stdlib, next(p for p in annotation if re.fullmatch(r"annotations-[\d.]+\.jar", p.name))]
    doc = dict(case=case, run=os.environ["GITHUB_RUN_ID"], revision=os.environ["GITHUB_SHA"],
               apk=sha(apk), dex=sha(dex), pins=PINS, libs={p.name: sha(p) for p in libs},
               javac=run("javac", "-version").stdout.strip(), readers={})
    if case == "kotlin-dex":
        cls, = build.rglob("org/sempersupra/aar/golden/kotlin/GoldenRecordFingerprint.class")
        doc["oracle"] = invoke(cls.parents[5], libs, OUT / "oracle")
        require(doc["oracle"]["stage"] == "execution" and doc["oracle"]["exit"] == 0 and
                len(doc["oracle"]["stdout"].splitlines()) == 4, "oracle")
        doc["driver"] = sha(HARNESS)
    for name in ("ddc", "jadx"):
        row = doc["readers"][name] = decode(doc, name, dex, libs, tmp)
        print(name, row["reader_exit"], row["compilation"], row["behavior"], flush=True)
        (OUT / "transfer.json").write_text(json.dumps(doc, sort_keys=True) + "\n")


if __name__ == "__main__":
    main(sys.argv[1])
