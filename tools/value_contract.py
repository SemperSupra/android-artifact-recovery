"""Run the disclosed value trial only on a fresh public emulator job."""
from pathlib import Path
import hashlib
import json
import os
import re
import subprocess
import sys
import zipfile

from value_reader import PACKAGE, PINS, read, require, sha

OUT = Path("out/value")
FIXTURES = Path("tests/fixtures/value")
BUILD = ("base", "swap")
FIELDS = {"fields": slice(1, 4), "hashCode": slice(4, 5), "string": slice(5, 6), "equality": slice(6, 12)}


def command(*args):
    return subprocess.run(args, capture_output=True, timeout=90, text=True, errors="replace")


def success(*args):
    p = command(*args)
    require(p.returncode == 0, f"{Path(args[0]).name} exit {p.returncode} {p.stderr[:220]}")
    return p.stdout.strip()


def valid(lines):
    if not isinstance(lines, list) or len(lines) != 8:
        return False
    for i, line in enumerate(lines):
        if not isinstance(line, str) or len(line) > 168:
            return False
        cells = line.split(" ")
        if len(cells) != 12 or cells[0] != str(i) or not re.fullmatch(r"V\(-?\d+,-?\d+,-?\d+\)", cells[5]):
            return False
        for value in cells[1:5]:
            if not re.fullmatch("-?[0-9]{1,10}", value) or not -(2**31) <= int(value) < 2**31:
                return False
        if not all(v in ("true", "false") for v in cells[6:]):
            return False
    return True


def compare(original, candidate):
    require(valid(original), "reference")
    if not valid(candidate):
        return dict(status="UNKNOWN")
    diff = {k: [i for i, (x, y) in enumerate(zip(original, candidate)) if x.split()[sl] != y.split()[sl]]
            for k, sl in FIELDS.items()}
    return dict(status="DIFFERENT" if any(diff.values()) else "MATCH", differences=diff)


def compile_one(folder, source, classpath):
    return command("javac", "-proc:none", "--release", "8", "-XDrawDiagnostics", "-classpath", classpath,
                   "-sourcepath", folder, "-d", folder, source)


def build(sdk, folder, relative, dest):
    files = list(folder.rglob("*.class"))
    require(files == [folder / relative], "class inventory")
    success(sdk / "build-tools/35.0.0/d8", "--release", "--min-api", "26", "--lib",
            sdk / "platforms/android-35/android.jar", "--output", dest, *files)
    with zipfile.ZipFile(dest) as z:
        require(z.namelist() == ["classes.dex"], "dex inventory")
        return z.read("classes.dex")


def device(run):
    listing = success("adb", "devices").splitlines()
    require(len(listing) == 2 and listing[0] == "List of devices attached"
            and re.fullmatch(r"emulator-\d+\s+device", listing[1]), "emulator")
    adb = ["adb", "-s", listing[1].split()[0]]
    props = ["ro.build.version.sdk", "ro.product.cpu.abi", "ro.kernel.qemu", "ro.build.fingerprint"]
    profile = [success(*adb, "shell", "getprop", p) for p in props]
    require(profile[:3] == ["35", "x86_64", "1"], "guest")
    root = "/data/local/tmp/value-" + str(int(run))
    success(*adb, "shell", "mkdir", root)
    return adb, root, profile


def send(adb, remote, path):
    target = remote + "/" + path.name
    success(*adb, "push", path, target)
    success(*adb, "shell", "chmod", "444", target)
    require(success(*adb, "shell", "sha256sum", target).split()[0] == sha(path), "transfer")
    return target


def observations(adb, remote, classes, jar, driver):
    target = send(adb, remote, jar)
    cp = os.pathsep.join(map(str, (OUT / "driver", classes)))
    host = command("java", "-Xverify:all", "-cp", cp, "ValueProbe")
    guest = command(*adb, "shell", "env", "CLASSPATH=" + driver + ":" + target,
                    "app_process64", "/system/bin", "ValueProbe")

    def rows(process):
        data = [v[6:] for v in process.stdout.splitlines() if v.startswith("VALUE ")]
        require(len(data) <= 16 and all(len(v) <= 256 for v in data), "bounded observation")
        return dict(exit=process.returncode, rows=data)

    return dict(host=rows(host), guest=rows(guest))


def paired(observed):
    if not observed:
        return None
    host, guest = observed["host"], observed["guest"]
    if host["exit"] or guest["exit"]:
        return None
    require(host["rows"] == guest["rows"], "host / device disagreement")
    return host["rows"]


def assess(item):
    require(item["read"]["dex"] == item["dex"], "reader input")
    return compare(paired(item["reference"]), paired(item.get("candidate")))


def trial(name):
    require(name in PINS and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted", "disposable job only")
    tmp = Path(os.environ["RUNNER_TEMP"])
    sdk = Path(os.environ["ANDROID_HOME"])
    OUT.mkdir(parents=True)
    doc = dict(run=os.environ["GITHUB_RUN_ID"], revision=os.environ["GITHUB_SHA"], case=name, builds={},
               reader=sha(Path(__file__).with_name("value_reader.py")), producer=sha(Path(__file__)),
               javac=success("javac", "-version"), d8=sha(sdk / "build-tools/35.0.0/lib/d8.jar"))
    try:
        adb, remote, doc["profile"] = device(doc["run"])
        source = (FIXTURES / "Value.java").read_text(encoding="utf-8")
        anchor = "31 * x + y;"
        require(source.count(anchor) == 1, "swap anchor")
        cls = PACKAGE / "Value.class"
        driver = None
        for variant in BUILD:
            stage = OUT / variant
            original, candidate = stage / "original", stage / "candidate"
            original.mkdir(parents=True)
            candidate.mkdir()
            src = stage / "Value.java"
            src.write_text(source if variant == "base" else source.replace(anchor, "31 * y + x;"), encoding="utf-8")
            require(compile_one(original, src, original).returncode == 0, "source build")
            if driver is None:
                probe = FIXTURES / "ValueProbe.java"
                folder = OUT / "driver"
                folder.mkdir()
                require(compile_one(folder, probe, original).returncode == 0, "probe build")
                jar = OUT / "driver.jar"
                binary = build(sdk, folder, "ValueProbe.class", jar)
                doc["driver"] = dict(source=sha(probe), bytecode=sha(folder / "ValueProbe.class"),
                                     dex=hashlib.sha256(binary).hexdigest())
                driver = send(adb, remote, jar)
            archive = stage / (variant + "-original.jar")
            dex = stage / "classes.dex"
            dex.write_bytes(build(sdk, original, cls, archive))
            item = doc["builds"][variant] = dict(source=sha(src), bytecode=sha(original / cls), dex=sha(dex))
            item["read"], recovered = read(name, tmp, dex, stage)
            item["compile"] = None
            if recovered:
                result = compile_one(candidate, recovered, candidate)
                item["compile"] = dict(exit=result.returncode, errors=re.findall(r"compiler\.err\.[\w.-]+", result.stderr)[:16])
                if result.returncode == 0:
                    jar = stage / (variant + "-recovered.jar")
                    item["recovered_dex"] = hashlib.sha256(build(sdk, candidate, cls, jar)).hexdigest()
                    item["candidate"] = observations(adb, remote, candidate, jar, driver)
            item["reference"] = observations(adb, remote, original, archive, driver)
            item["comparison"] = assess(item)
            print(variant, item["comparison"], flush=True)
        a, b = [doc["builds"][k] for k in BUILD]
        require(a["dex"] != b["dex"], "identical builds")
        first, second = [paired(x["reference"]) for x in (a, b)]
        doc["contrast"] = compare(first, second)
        require(doc["contrast"] == dict(status="DIFFERENT", differences=dict(
            fields=[], hashCode=[1, 2, 5, 6, 7], string=[], equality=[])), "original contrast")
        require(compare(first, first[:-1])["status"] == "UNKNOWN", "short control")
    finally:
        (OUT / "check.json").write_text(json.dumps(doc, sort_keys=True) + "\n")


if __name__ == "__main__":
    trial(sys.argv[1])
