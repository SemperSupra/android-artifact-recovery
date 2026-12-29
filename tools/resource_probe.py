"""Static recovery of explicit rows from fixed, locally built Android resources."""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time
from xml.etree import ElementTree as ET
import zipfile

ROOT = Path("out/resources")
PINS = {"apktool": "66cf4524a4a45a7f56567d08b2c9b6ec237bcdd78cee69fd4a59c8a0243aeafa",
        "apkeditor": "a9cd40df818845456be6d696de6110c89edf4b0a0580cb83438ed6b25a366e67"}
PHRASES = {
    "values": "Morning", "values-ar": "صباح الخير", "values-de": "Guten Morgen",
    "values-es": "Buenos días", "values-fr": "Bonjour", "values-hi": "सुप्रभात",
    "values-ja": "おはよう", "values-ko": "좋은 아침", "values-pt-rBR": "Bom dia",
    "values-ru": "Доброе утро", "values-b+sr+Latn": "Dobro jutro",
    "values-zh-rCN": "早上好", "values-zh-rTW": "早安",
}
EXCHANGE = ["values-zh-rCN/phrase", "values-zh-rTW/phrase"]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def command(*args):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE,
                          text=True, timeout=90).stdout.strip()


def rows(altered):
    result = {f"values/fallback_{i:02}": f"Default {i:02}" for i in range(64)}
    for directory, text in PHRASES.items():
        result[directory + "/phrase"] = text
        result[directory + "/shared"] = "☀ 07:30"
    if altered:
        a, b = EXCHANGE
        result[a], result[b] = result[b], result[a]
    return result


def delta(expected, observed):
    return sorted(k for k in expected.keys() | observed.keys() if expected.get(k) != observed.get(k))


def write_resources(folder, values):
    for directory in PHRASES:
        path = folder / directory
        path.mkdir(parents=True)
        root = ET.Element("resources")
        for key, text in sorted(values.items()):
            qualifier, name = key.split("/")
            if qualifier == directory:
                ET.SubElement(root, "string", name=name).text = text
        ET.ElementTree(root).write(path / "strings.xml", encoding="utf-8", xml_declaration=True)


def read_resources(folder):
    result = {}
    files = sorted(folder.rglob("res/values*/*.xml"))
    require(0 < len(files) <= 64, "no or excessive XML")
    for path in files:
        require(path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(folder.resolve())
                and path.stat().st_size < 32768, "file bounds")
        tree = ET.parse(path).getroot()
        require(tree.tag == "resources", "unexpected root")
        for node in tree:
            if node.tag == "public":
                continue
            require(node.tag == "string" or node.tag == "item" and node.get("type") == "string",
                    "unexpected resource type")
            key = path.parent.name + "/" + node.attrib["name"]
            require(key not in result and len(node) == 0 and node.text is not None, "duplicate or complex row")
            result[key] = node.text
    require(result, "no text rows")
    return result


def layout(data):
    """Count type flags only for our single-package linked table. No string decoding."""
    def chunks(start, end):
        while start < end:
            require(start + 8 <= end, "short chunk")
            kind, header, size = struct.unpack_from("<HHI", data, start)
            require(8 <= header <= size <= end - start, "invalid chunk size")
            yield kind, start, start + header, start + size
            start += size

    table, = chunks(0, len(data))
    require(table[0] == 2, "table type")
    package, = [c for c in chunks(*table[2:]) if c[0] == 0x0200]
    flags = []
    for kind, start, body, end in chunks(*package[2:]):
        if kind == 0x0201:
            require(body >= start + 20, "short type")
            flags.append(data[start + 9])
    require(flags, "missing types")
    return {"type_flags": flags, "sparse_count": sum(v & 1 for v in flags)}


def package(tool, stage, variant, minimum, altered):
    values = rows(altered)
    write_resources(stage / "res", values)
    require(read_resources(stage) == values, "source XML")
    manifest = stage / "AndroidManifest.xml"
    manifest.write_text('<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
                        'package="org.example.sunrise"><application android:hasCode="false" '
                        'android:label="@string/phrase"/></manifest>')
    flat = stage / "compiled.zip"
    apk = stage / "resources.apk"
    sdk = Path(os.environ["ANDROID_HOME"]) / "platforms/android-35/android.jar"
    command(tool, "compile", "--dir", stage / "res", "-o", flat)
    mode = ["--enable-sparse-encoding"] if variant == "sparse" else []
    command(tool, "link", "-o", apk, "--manifest", manifest, "--min-sdk-version", minimum,
            "-I", sdk, *mode, flat)
    with zipfile.ZipFile(apk) as z:
        require(sorted(z.namelist()) == ["AndroidManifest.xml", "resources.arsc"], "APK inventory")
        data = z.read("resources.arsc")
    return apk, dict(apk=digest(apk.read_bytes()), table=digest(data), size=len(data),
                     manifest=digest(manifest.read_bytes()), **layout(data),
                     aapt2=command(tool, "dump", "resources", apk))


def inspect(name, stage, apk, identity, altered):
    jar = Path(os.environ["RUNNER_TEMP"]) / (name + ".jar")
    require(digest(jar.read_bytes()) == PINS[name], "provider pin")
    folder = stage / name
    start = time.monotonic()
    if name == "apktool":
        command("java", "-jar", jar, "d", "-s", "-o", folder, apk)
    else:
        command("java", "-jar", jar, "d", "-t", "xml", "-i", apk, "-o", folder)
    require(digest(apk.read_bytes()) == identity, "APK changed")
    result = read_resources(folder)
    errors = delta(rows(altered), result)
    control = delta(rows(False), result)
    return dict(observed=result, differences=errors, against_original=control,
                status="MATCH" if not errors else "DIFFERENT",
                elapsed_ms=round((time.monotonic() - start) * 1000))


def boundary(minimum, pairs):
    require(minimum in ("31", "32") and set(pairs) == {"default", "sparse"}, "pair")
    for mode, packages in pairs.items():
        require(set(packages) == {"original", "exchange"} and
                len({v["table"] for v in packages.values()}) == 2, "exchange identity")
        count = 12 if mode == "sparse" and minimum == "32" else 0
        for item in packages.values():
            flags = item["type_flags"]
            require(len(flags) == 13 and sum(f & 1 for f in flags) == item["sparse_count"] == count,
                    "sparse boundary")
    for label in pairs["default"]:
        identical = pairs["default"][label]["table"] == pairs["sparse"][label]["table"]
        require(identical == (minimum == "31"), "table comparison")


def main(minimum):
    require(minimum in ("31", "32") and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted", "hosted only")
    tool = Path(os.environ["ANDROID_HOME"]) / "build-tools/35.0.0/aapt2"
    doc = dict(minimum=minimum, revision=os.environ["GITHUB_SHA"], run=os.environ["GITHUB_RUN_ID"],
               version=command(tool, "version"), aapt2=digest(tool.read_bytes()), pins=PINS, packages={})
    require(Counter(rows(False).values()) == Counter(rows(True).values()) and
            delta(rows(False), rows(True)) == EXCHANGE, "exchange")
    passed = True
    for variant in ("default", "sparse"):
        doc["packages"][variant] = {}
        for label in ("original", "exchange"):
            stage = ROOT / variant / label
            stage.mkdir(parents=True)
            altered = label == "exchange"
            apk, item = package(tool, stage, variant, minimum, altered)
            doc["packages"][variant][label] = item
            item["readers"] = {}
            for name in PINS:
                try:
                    row = inspect(name, stage, apk, item["apk"], altered)
                except (OSError, ValueError, KeyError, ET.ParseError, subprocess.SubprocessError) as exc:
                    row = dict(status="UNKNOWN", error=type(exc).__name__ + " " + str(exc)[:240])
                item["readers"][name] = row
                print(variant, label, name, item["sparse_count"], row["status"],
                      row.get("error", row.get("differences")), flush=True)
                passed &= row["status"] == "MATCH" and row["against_original"] == (EXCHANGE if altered else [])
                (ROOT / "resources.json").write_text(json.dumps(doc, ensure_ascii=False, sort_keys=True) + "\n")
    boundary(minimum, doc["packages"])
    require(passed, "review reader evidence")


if __name__ == "__main__":
    main(sys.argv[1])
