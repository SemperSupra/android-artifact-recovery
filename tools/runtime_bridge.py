"""Runtime differential on the same DEX as the raw compile observations."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import zipfile

import api_map
from apk_transfer import sha, diagnostics, require, run
from app_assist import managed, native, GETTERS, object_variants
from qualify_native_observations import VECTORS, reference
from qualify_art_payload import compare, inventory, LIB

ROOT = Path("out/bridge")
FIXTURE = Path("tests/fixtures/ReleaseProbe.java")
TEXT = ["", "# ignored\n\nbad", "= missing\n = \n", "a=1", "one=\n",
        "Z = x\nA = b\nA= a\n", "a=  a  b \n A=a  b\n", "z=1\r\n#b=c\r key =x=y",
        "Ä= 笑顔 \n茶=緑\n", "a=one\ttwo\nb=3", "UPPER=LOWER\nupper=lower",
        "# AAR sample\n Beta = two   words\nalpha= one\nbeta=second\n"]
NATIVE = "jni-native"


def encode(data):
    return base64.b64encode(data).decode()


def canonical(sample):
    pairs = []
    for line in sample.splitlines():
        key, sep, body = line.strip().partition("=")
        if sep and key.strip() and not key.startswith("#"):
            pairs.append((key.strip().lower(), " ".join(body.split())))
    data = "".join(f"{key}={value}\n" for key, value in sorted(pairs)).encode("utf-8")
    return f"{encode(data)} {hashlib.sha256(data).hexdigest()} {len(pairs)} {len(set(k for k, _ in pairs))}"


def indexed(rows):
    return [f"{i} {v}" for i, v in enumerate(rows)]


def values(case):
    if case == NATIVE:
        samples = list(VECTORS.values())
        rows = [" ".join(map(str, reference(x))) for x in samples]
        order = [0, 2, 1, 3, 4, 5]
    else:
        samples = [v.encode("utf-8") for v in TEXT]
        rows = list(map(canonical, TEXT))
        order = list(reversed(range(len(samples))))
    return {key: ("".join(encode(samples[i]) + "\n" for i in ix), indexed([rows[i] for i in ix]))
            for key, ix in (("normal", list(range(len(samples)))), ("crossed", order),
                            ("missing", list(range(len(samples)-1))))}


def score(case, output, normal):
    if case == NATIVE:
        return compare(output)
    rows = [s[2:] for s in output.splitlines() if s.startswith("K ")]
    if len(rows) != len(normal) or not all(
            re.fullmatch(rf"{i} [A-Za-z0-9+/=]* [a-f0-9]{{64}} \d+ \d+", line)
            for i, line in enumerate(rows)):
        return "UNKNOWN"
    return "MATCH" if rows == normal else "DIFFERENT"


def compile_set(root, sources, libraries):
    root.mkdir()
    files = []
    for name, text in sources.items():
        require(Path(name).name == name and name.endswith(".java"), "file name")
        src = root / name
        src.write_text(text, encoding="utf-8")
        files.append(src)
    classes = root / "classes"
    classes.mkdir()
    proc = run("javac", "-proc:none", "-XDrawDiagnostics", "-classpath", os.pathsep.join(map(str, libraries)),
               "-sourcepath", classes, "-d", classes, *files)
    detail = diagnostics(proc)
    require(proc.returncode == 0 or proc.returncode == 1 and detail["error_count"], "javac infrastructure")
    return dict(sources={p.name: sha(p) for p in files}, javac=detail,
                diagnostics=[l[:512] for l in proc.stderr.splitlines() if "compiler.err." in l][:16])


def extra_sources(doc):
    folder = Path("out/apk-transfer/ddc/source/org/sempersupra/aar/golden/kotlin")
    names = [f"GoldenRecordFingerprint$$ExternalSyntheticLambda{i}.java" for i in range(8)]
    extra = {}
    for name in names:
        source = folder / name
        if not source.exists():
            continue
        require(source.resolve().parent == folder.absolute() and not source.is_symlink() and
                0 < source.stat().st_size <= 8192, "lambda input")
        extra[name] = source.read_text(encoding="utf-8")
    doc["lambda_files"] = {name: name in extra for name in names}
    return extra


def dex_build(sdk, classes, output, libs=()):
    inputs = sorted(classes.rglob("*.class"))
    require(inputs and (not libs or all(
        p.relative_to(classes).as_posix().startswith("org/sempersupra/aar/golden/") for p in inputs)),
        "class inventory")
    api_map.command(sdk / "build-tools/35.0.0/d8", "--release", "--min-api", "26", "--lib",
                    sdk / "platforms/android-35/android.jar", "--output", output, *inputs, *libs)
    with zipfile.ZipFile(output) as archive:
        require([i for i in archive.namelist() if i.endswith(".dex")] == ["classes.dex"], "dex inventory")
        return hashlib.sha256(archive.read("classes.dex")).hexdigest()


def prepare(doc, parent, sdk, libs):
    case = doc["case"]
    classes = ROOT / "driver"
    classes.mkdir()
    api_map.command("javac", "--release", "8", "-d", classes, FIXTURE)
    doc["driver"] = dict(source=sha(FIXTURE), dex=dex_build(sdk, classes, ROOT / "driver.jar"))
    for name, row in parent["readers"].items():
        raw = row["raw"]
        original = parent["baseline"]["readers"][name]
        require(original["compilation"] == "FAILED" and
                {k: hashlib.sha256(v.encode()).hexdigest() for k, v in raw.items()} == original["sources"],
                "raw input")
        extra = {}
        if case != NATIVE and name == "ddc":
            extra = extra_sources(doc)
            if len(extra) == 8:
                doc["with_lambdas"] = compile_set(ROOT / "expanded", {**raw, **extra}, libs)
        transform = native if case == NATIVE else managed
        sources, changes = transform(raw, name)
        arms = {name: {**sources, **extra}}
        if case == NATIVE and name == "ddc":
            require(original["sources"]["PayloadStats.java"] ==
                    "f2935df989c77e18b0ab4e45333a572550f330d9f24e371269208f7c5ce0e153", "data class")
            arms.update(object_variants(sources))
        for arm, files in arms.items():
            dest = ROOT / arm
            item = doc["candidates"][arm] = compile_set(dest, files, libs)
            item.update(changes=changes + ([] if arm == name else ["hashCode-" + arm]), behavior="UNKNOWN")
            require(item["javac"]["exit"] == 0, "assisted compilation changed")
            item["dex"] = dex_build(sdk, dest / "classes", dest / "candidate.jar", libs)
            print(arm, item["javac"], flush=True)


def expected_code(values, name):
    value, *fields = values
    code = (value >> 32) ^ value
    for field in fields:
        code = 31 * code + (fields[-1] if name == "ddc" else field)
    return ((code + int(name == "changed") + 2**31) % 2**32) - 2**31


def check_objects(name, item, original):
    for label in ("normal", "crossed", "missing"):
        rows = item[label]["rows"]
        objects = item[label]["objects"]
        reference_rows = original[label]["objects"]
        require(len(rows) == len(objects) == len(reference_rows), "object length")
        for i, (row, obj, ref) in enumerate(zip(rows, objects, reference_rows)):
            index, observed, rest = obj.split(" ", 2)
            fields = list(map(int, row.split()[1:]))
            require(index == str(i) and len(fields) == 6 and rest == ref.split(" ", 2)[2] and
                    rest.endswith(" true true false"), "string or equality drift")
            require(int(observed) == expected_code(fields, name), "unexpected hashCode")
    indices = {"changed": list(range(6)), "ddc": list(range(1, 6))}.get(name, [])
    require(item["different_objects"] == indices, "object discrimination")



def emulator(output):
    lines = output.strip().splitlines()
    require(len(lines) == 2 and lines[0] == "List of devices attached" and
            re.fullmatch(r"emulator-\d+\s+device", lines[1]), "emulator")
    return lines[1].split()[0]


def observe(doc, apk, libs):
    case = doc["case"]
    require(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "requires a disposable GitHub-hosted runner")
    adb = ["adb", "-s", emulator(api_map.command("adb", "devices"))]
    props = ["ro.build.version.sdk", "ro.product.cpu.abi", "ro.kernel.qemu", "ro.build.fingerprint"]
    doc["profile"] = [api_map.command(*adb, "shell", "getprop", p).strip() for p in props]
    require(doc["profile"][:3] == ["35", "x86_64", "1"], "guest profile")
    remote = "/data/local/tmp/bridge-" + str(int(doc["run"]))
    api_map.command(*adb, "shell", "mkdir", remote)

    def send(path, name):
        target = remote + "/" + name
        api_map.command(*adb, "push", path, target)
        api_map.command(*adb, "shell", "chmod", "444", target)
        require(sha(path) == api_map.command(*adb, "shell", "sha256sum", target).split()[0], "transfer")
        doc["sent"][name] = sha(path)
        return target

    driver = send(ROOT / "driver.jar", "driver.jar")
    if case == NATIVE:
        native_data = inventory(apk)
        doc["native"] = native_data["native"]
        with zipfile.ZipFile(apk) as archive:
            (ROOT / LIB).write_bytes(archive.read("lib/x86_64/" + LIB))
        send(ROOT / LIB, LIB)
        require(doc["sent"][LIB] == doc["native"]["x86_64"] ==
                "a620e4ede96182c4d907a379a1dc736ca76b939bbded81273e7ff1b949b89bc3", "ELF mismatch")
    vectors = values(case)
    files = {}
    for key, (data, _) in vectors.items():
        path = ROOT / (key + ".txt")
        path.write_text(data)
        files[key] = send(path, path.name)
    arms = ("original", "ddc", "jadx", "ordered", "changed") if case == NATIVE else ("original", "ddc", "jadx")
    require(set(doc["candidates"]) == set(arms[1:]), "candidate set")
    for name in arms:
        part = doc["original"] if name == "original" else doc["candidates"][name]
        require("dex" in part, "missing arm")
        original = name == "original"
        path = apk if original else ROOT / name / "candidate.jar"
        payload = send(path, "original.apk" if original else name + ".jar")
        if case != NATIVE:
            if original:
                build = Path("goldens/kotlin-dex/app/build")
                match, = build.rglob("org/sempersupra/aar/golden/kotlin/GoldenRecordFingerprint.class")
                classes = match.parents[5]
            else:
                classes = ROOT / name / "classes"
            cp = os.pathsep.join(map(str, [ROOT / "driver", classes, *libs]))
            host = api_map.command("java", "-Xverify:all", "-cp", cp, "ReleaseProbe", ROOT / "normal.txt")
            part["host"] = [s[2:] for s in host.splitlines() if s.startswith("K ")]
        for label, inputs in files.items():
            cp = driver if case == NATIVE else driver + ":" + payload
            arguments = [payload, remote, GETTERS[name]] if case == NATIVE else []
            proc = run(*adb, "shell", "env", "CLASSPATH=" + cp, "app_process64", "/system/bin",
                       "ReleaseProbe", inputs, *arguments)
            prefix = "AAR " if case == NATIVE else "K "
            lines = proc.stdout.splitlines()
            observation = dict(exit=proc.returncode, rows=[s[len(prefix):] for s in lines if s.startswith(prefix)],
                               score=score(case, proc.stdout, vectors["normal"][1]) if not proc.returncode else "UNKNOWN")
            part[label] = observation
            if proc.returncode:
                observation["diagnostic"] = proc.stderr[-1024:]
                raise ValueError(f"{name} {label} execution")
            if case == NATIVE:
                getter, = [s[7:] for s in lines if s.startswith("GETTER ")]
                require(getter == GETTERS[name], "getter identity")
                observation["getter"] = getter
                observation["objects"] = [s[7:] for s in lines if s.startswith("OBJECT ")]
                require(len(observation["objects"]) == len(vectors[label][1]), "object coverage")
            print(name, label, observation["score"], flush=True)
        require(part["normal"]["rows"] == part.get("host", part["normal"]["rows"]), "host/ART drift")
        for label, verdict in (("normal", "MATCH"), ("crossed", "DIFFERENT"), ("missing", "UNKNOWN")):
            require(part[label]["rows"] == vectors[label][1] and part[label]["score"] == verdict,
                    f"{name} {label} value mismatch")
        if case == NATIVE:
            expected = doc["original"]["normal"]["objects"]
            observed = part["normal"]["objects"]
            part["different_objects"] = [i for i, (x, y) in enumerate(zip(expected, observed)) if x != y]
            check_objects(name, part, doc["original"])
        part["behavior"] = "FIELDS_MATCH" if case == NATIVE else "MATCH"


def checked_parent(raw, expected):
    parent = json.loads(raw)
    require((json.dumps(parent, sort_keys=True) + "\n").encode() == raw, "report encoding")
    require(parent["case"] == expected and parent["baseline"]["case"] == expected and
            all(parent[k] == parent["baseline"][k] for k in ("revision", "run")), "report identity")
    baseline = (json.dumps(parent["baseline"], sort_keys=True) + "\n").encode()
    require(hashlib.sha256(baseline).hexdigest() == parent["parent"], "baseline identity")
    return parent


def main(case):
    api_map.main(case)
    report = Path("out/apk-transfer/api.json").read_bytes()
    parent = checked_parent(report, case)
    base = parent["baseline"]
    build = Path("goldens") / case / "app/build"
    apk, = (build / "outputs/apk/release").glob("*.apk")
    require(sha(apk) == base["apk"], "original changed")
    ROOT.mkdir(parents=True)
    doc = dict(run=base["run"], revision=base["revision"], case=case, candidates={}, sent={},
               api=hashlib.sha256(report).hexdigest(), api_record=parent,
               original=dict(apk=sha(apk), dex=base["dex"]),
               raw={k: v["sources"] for k, v in base["readers"].items()}, pins=base["pins"], libs=base["libs"])
    try:
        cache = Path.home() / ".gradle/caches/modules-2/files-2.1"
        libs = []
        for name in base["libs"]:
            lib, = [p for p in cache.rglob(name) if sha(p) == base["libs"][name]]
            libs.append(lib)
        sdk = Path(os.environ["ANDROID_HOME"])
        doc["d8"] = api_map.command(sdk / "build-tools/35.0.0/d8", "--version").strip()
        prepare(doc, parent, sdk, libs)
        observe(doc, apk, libs)
    finally:
        (ROOT / "runtime.json").write_text(json.dumps(doc, sort_keys=True) + "\n")


if __name__ == "__main__":
    main(sys.argv[1])
