"""Known-build Kotlin property observations for the two fixed releases."""
import json
import os
from pathlib import Path
import re
import runpy
import sys

parent = runpy.run_path(str(Path(__file__).with_name("apk_transfer.py")))
out, sha, require, run = (parent[k] for k in ("OUT", "sha", "require", "run"))
PIN = "3bdbca74dcd5ce04bedbf7c038866a6a6ba2cb051b6912de50c2560fcead9cff"
OWNERS = {"kotlin-dex": ("org.sempersupra.aar.golden.kotlin.GoldenRecordFingerprint$Result", 4),
          "jni-native": ("org.sempersupra.aar.golden.jni.PayloadStats", 6)}


def bind(owner, method, jvm, dex):
    if not method.startswith("get") or ":()" not in method:
        return "UNKNOWN"
    signature = owner + "." + method
    return "OBSERVED" if jvm.count(signature) == dex.count(signature) == 1 else "UNKNOWN"


def validate(owner, method, jvm, dex):
    signature = owner + "." + method
    require(bind(owner, method, jvm, dex) == "OBSERVED", "unmatched getter")
    wrong = method.split(":")[0] + ":()V"
    for control in ([x for x in dex if x != signature], dex + [signature],
                    [x if x != signature else owner + "." + wrong for x in dex],
                    [x if x != signature else "other." + method for x in dex]):
        require(bind(owner, method, jvm, control) == "UNKNOWN", "insensitive mapping")


def command(*args):
    result = run(*args)
    if result.returncode:
        raise ValueError(f"{Path(args[0]).name} failed: {result.stderr[:350]}")
    return result.stdout


def reference(case, libs, dex):
    owner, count = OWNERS[case]
    path = owner.replace(".", "/") + ".class"
    cls, = (Path("goldens") / case / "app/build").rglob(path)
    jar = Path(os.environ["RUNNER_TEMP"]) / "metadata.jar"
    require(sha(jar) == PIN, "metadata reader")
    driver = Path("tests/fixtures/PropertyProbe.java")
    classes = out / "probe"
    classes.mkdir()
    cp = os.pathsep.join(map(str, [*libs, jar]))
    command("javac", "-proc:none", "-cp", cp, "-d", classes, driver)
    cp = os.pathsep.join([str(classes), cp, str(cls.parents[5])])
    rows = command("java", "-Xverify:all", "-cp", cp, "PropertyProbe", owner).splitlines()
    properties, jvm = {}, []
    for line in rows:
        kind, key, signature = line.split("\t")
        if kind == "getter":
            require(key not in properties, "property collision")
            properties[key] = signature
        else:
            require(kind == "method" and key == owner, "unexpected method")
            jvm.append(key + "." + signature)
    sdk = Path(os.environ["ANDROID_HOME"]) / "build-tools/35.0.0/dexdump"
    text = command(sdk, "-d", dex)
    listing = [m for m in re.findall(r"\|\[[0-9a-f]+\] ([^\n]+)", text) if m.startswith(owner + ".get")]
    require(len(properties) == len(set(properties.values())) == len(listing) == count, "getter coverage")
    for getter in properties.values():
        validate(owner, getter, jvm, listing)
    return dict(owner=owner, properties=properties, jvm=sorted(jvm), dex=sorted(listing),
                sdk=sha(sdk), driver=sha(driver), metadata=PIN, bytecode=sha(cls))


def diagnose(doc, provider, libs):
    row = doc["readers"][provider]
    folder = out / provider / "source"
    if provider == "jadx":
        folder /= "sources"
    folder = folder / "org/sempersupra/aar/golden" / parent["CASES"][doc["case"]][1]
    sources = [folder / (name + ".java") for name in parent["CASES"][doc["case"]][2]]
    require({p.name: sha(p) for p in sources} == row["sources"], "raw source changed")
    target = out / (provider + "-diagnostics")
    target.mkdir()
    cp = run("javac", "-proc:none", "-XDrawDiagnostics", "-classpath", os.pathsep.join(map(str, libs)),
             "-sourcepath", target, "-d", target, *sources)
    require(cp.returncode == 1 and parent["diagnostics"](cp) == row["javac"], "changed diagnostics")
    diagnostics = [s for s in cp.stderr.splitlines() if "compiler.err." in s]
    require(len(diagnostics) == row["javac"]["error_count"] and
            all(len(s) < 2048 for s in diagnostics), "diagnostic coverage")
    return dict(diagnostics=diagnostics, raw={p.name: p.read_text(encoding="utf-8") for p in sources})


def main(case):
    parent["main"](case)
    report = out / "transfer.json"
    doc = json.loads(report.read_bytes())
    registered = json.loads(Path("tests/fixtures/application-pins.json").read_bytes())[case]
    require(doc["apk"] == registered["apk"] and doc["libs"] == registered["libs"] and
            {k: v["sources"] for k, v in doc["readers"].items()} == registered["sources"], "baseline")
    cache = Path.home() / ".gradle/caches/modules-2/files-2.1"
    libs = []
    for name in ("kotlin-stdlib-2.0.21.jar", "annotations-13.0.jar"):
        lib, = [p for p in cache.rglob(name) if sha(p) == doc["libs"][name]]
        libs.append(lib)
    record = dict(case=case, run=doc["run"], revision=doc["revision"], parent=sha(report), baseline=doc,
                  readers={name: diagnose(doc, name, libs) for name in ("ddc", "jadx")})
    path = out / "api.json"
    path.write_text(json.dumps(record, sort_keys=True) + "\n")
    record["reference"] = reference(case, libs, out / "classes.dex")
    require(sha(out / "classes.dex") == doc["dex"] and sha(report) == record["parent"], "input drift")
    path.write_text(json.dumps(record, sort_keys=True) + "\n")
    print(case, record["reference"]["properties"])


if __name__ == "__main__":
    main(sys.argv[1])
