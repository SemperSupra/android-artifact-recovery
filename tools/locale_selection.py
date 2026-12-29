"""Observe known Android resource choices in disposable test APKs."""
import base64
import json
import os
from pathlib import Path
import re
import sys
import zipfile

from resource_probe import PHRASES, command, digest, package, require, rows

OUT = Path("out/selection")
TEST = Path("tests/fixtures/Selection.java")
AAPT = "d1096e11aba9c974644369ee3c50d239acac3f3428ffa928e5b9c14dfb7a57de"
TABLES = {
    "default-original": "a56c700df943c4d60d6d6d5e5534cb8cbe70f3667b6aea98b8a3a771e99dc36c",
    "default-exchange": "b7bb44478cfbb4d0b76aaf73689e902fcc529771ac5b4bd28982d966c451d7a2",
    "sparse-original": "8c630c3da26c978b120fea65d6d77e4ff4bd7b902aaf3698a0ff9da8230cb825",
    "sparse-exchange": "a20e2b8c099eb6f00c7d1fc883062da6c3e0a44b4971e01858f07ecc590ab514",
}
REQUESTS = {"en-US": "values", "it-IT": "values", "ar": "values-ar", "de": "values-de",
            "es": "values-es", "fr": "values-fr", "hi": "values-hi", "ja": "values-ja",
            "ko": "values-ko", "pt-BR": "values-pt-rBR", "ru": "values-ru",
            "sr-Latn": "values-b+sr+Latn", "zh-CN": "values-zh-rCN", "zh-TW": "values-zh-rTW"}
EXTRA = ["zh-HK", "zh-SG", "sr-Cyrl", "it-IT,de", "it-IT,ja"]
QUERIES = list(REQUESTS) + EXTRA
MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
 package="org.example.sunrise">
 <application android:hasCode="true" android:label="@string/phrase"/>
 <instrumentation android:name=".Selection" android:targetPackage="org.example.sunrise"/>
</manifest>"""


def parse(stdout):
    require(stdout.endswith("INSTRUMENTATION_CODE: -1"), "instrumentation")
    observed = {}
    for line in stdout.splitlines():
        if not line.startswith("INSTRUMENTATION_RESULT: choice"):
            continue
        key, value = line.split("=", 1)
        request, locales, phrase, shared, fallback = value.split()
        require(request not in observed and key == "INSTRUMENTATION_RESULT: choice" + str(QUERIES.index(request)),
                "duplicate or crossed record")
        fields = [base64.b64decode(v, validate=True).decode("utf-8") for v in (phrase, shared, fallback)]
        observed[request] = dict(locales=locales, strings=fields)
    require(set(observed) == set(QUERIES), "missing locale")
    return observed


def check(observed, exchange):
    expected = rows(exchange)
    require(set(REQUESTS.values()) == set(PHRASES), "explicit coverage")
    for tag, data in observed.items():
        phrase, shared, fallback = data["strings"]
        require(shared == "☀ 07:30" and fallback == "Default 00" and phrase in PHRASES.values(),
                "unexpected lookup")
        if tag in REQUESTS:
            require(phrase == expected[REQUESTS[tag] + "/phrase"], "phrase " + tag)
    changes = [k for k, v in REQUESTS.items() if observed[k]["strings"][0] != PHRASES[v]]
    require(changes == (["zh-CN", "zh-TW"] if exchange else []), "exchange")
    return changes


def build_driver(tools, sdk, key):
    classes = OUT / "classes"
    classes.mkdir()
    command("javac", "--release", "8", "-classpath", sdk, "-d", classes, TEST)
    command(tools / "d8", "--release", "--min-api", "32", "--lib", sdk, "--output", OUT,
            classes / "org/example/sunrise/Selection.class")
    command("keytool", "-genkeypair", "-alias", "fixture", "-keystore", key, "-keyalg", "RSA",
            "-keysize", "2048", "-storepass", "android", "-keypass", "android",
            "-validity", "1", "-dname", "CN=Disposable Fixture")
    (OUT / "AndroidManifest.xml").write_text(MANIFEST)
    return (OUT / "classes.dex").read_bytes()


def installable(tools, sdk, key, stage, sparse, dex, table):
    dest = stage / "driver.apk"
    flags = ["--enable-sparse-encoding"] if sparse else []
    command(tools / "aapt2", "link", "-o", dest, "--manifest", OUT / "AndroidManifest.xml",
            "--min-sdk-version", "32", "--target-sdk-version", "35", "-I", sdk, *flags, stage / "compiled.zip")
    with zipfile.ZipFile(dest, "a") as archive:
        archive.writestr("classes.dex", dex)
    aligned = stage / "aligned.apk"
    command(tools / "zipalign", "4", dest, aligned)
    command(tools / "apksigner", "sign", "--ks", key, "--ks-pass", "pass:android", aligned)
    command(tools / "apksigner", "verify", aligned)
    with zipfile.ZipFile(aligned) as archive:
        require(digest(archive.read("resources.arsc")) == table and archive.read("classes.dex") == dex,
                "instrumented table or code drift")
    return aligned


def main(api):
    require(api in ("32", "35") and os.environ.get("GITHUB_ACTIONS") == "true" and
            os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted", "job")
    home = Path(os.environ["ANDROID_HOME"])
    tools = home / "build-tools/35.0.0"
    sdk = home / "platforms/android-35/android.jar"
    devices = command("adb", "devices").splitlines()
    require(len(devices) == 2 and devices[0] == "List of devices attached" and
            re.fullmatch(r"emulator-\d+\s+device", devices[1]), "emulator")
    adb = ["adb", "-s", devices[1].split()[0]]
    props = ["ro.build.version.sdk", "ro.product.cpu.abi", "ro.kernel.qemu", "ro.build.fingerprint"]
    profile = [command(*adb, "shell", "getprop", p) for p in props]
    require(profile[:3] == [api, "x86_64", "1"], "guest")
    OUT.mkdir(parents=True)
    doc = dict(case=api, revision=os.environ["GITHUB_SHA"], run=os.environ["GITHUB_RUN_ID"],
               profile=profile, source=digest(TEST.read_bytes()), aapt2=digest((tools / "aapt2").read_bytes()),
               samples={})
    try:
        require(doc["aapt2"] == AAPT, "SDK drift")
        key = Path(os.environ["RUNNER_TEMP"]) / "selection.p12"
        dex = build_driver(tools, sdk, key)
        doc["driver"] = digest(dex)
        for label, table in TABLES.items():
            layout, version = label.split("-")
            altered = version == "exchange"
            stage = OUT / label
            stage.mkdir()
            apk, details = package(tools / "aapt2", stage, layout, "32", altered)
            part = doc["samples"][label] = {k: v for k, v in details.items() if k != "aapt2"}
            require(part["table"] == table and part["sparse_count"] == (12 if layout == "sparse" else 0),
                    "fixture identity")
            target = installable(tools, sdk, key, stage, layout == "sparse", dex, table)
            part["instrumented"] = digest(target.read_bytes())
            require("Success" in command(*adb, "install", "-r", target), "install")
            output = command(*adb, "shell", "am", "instrument", "-w", "-e", "queries", ":".join(QUERIES),
                             "org.example.sunrise/.Selection")
            part["rows"] = parse(output)
            part["differences"] = check(part["rows"], altered)
            if layout == "sparse":
                require(part["rows"] == doc["samples"]["default-" + version]["rows"], "layout disagreement")
            print(label, len(part["rows"]), part["differences"], flush=True)
    finally:
        (OUT / "check.json").write_text(json.dumps(doc, sort_keys=True) + "\n")


if __name__ == "__main__":
    main(sys.argv[1])
