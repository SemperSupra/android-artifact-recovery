"""One additional pass over fixed, correct Peak outputs. No input arguments."""
import json
import os
from pathlib import Path
import runpy

trial = runpy.run_path(str(Path(__file__).with_name("compiler_probe.py")))
require, command, root = (trial[k] for k in ("require", "command", "ROOT"))
# Public backend comparison 52472015355
PINS = {
    "mutant-dx": "5bd66fbf006a7462a544f6e06d48ad6d3d8730b8ee28775a38fa5bedb3a25bdd",
    "mutant-dx-ddc": "f2076192a4c1d79dad9ce7a5c24d3d76a66ca07295f8106aa8e914a732d1603e",
    "mutant-dx-jadx": "a1a759b08ddb4d4343470c4abf9e61daa38737ccf6635e03b4961f4dc1fba5dd",
    "mutant-javac": "a1a759b08ddb4d4343470c4abf9e61daa38737ccf6635e03b4961f4dc1fba5dd",
    "mutant-javac-ddc": "f06b2a3e6cd76dcf400018f725390852dd8b5a13923afb300b5035cbde66291f",
    "mutant-javac-jadx": "861ca7309d1602ec68512cc0bfa078c676a02959f7dada805f738364c5b2383d",
    "original-dx": "ed569a38dadac94b689ce24b65451d50d49e2302cb5f64b111b46b9bc69ea7b9",
    "original-dx-ddc": "09d662e60395fcf896c71164385993e8f5e6656212ea51929584d22c35a97e3e",
    "original-dx-jadx": "6c39073106b299fbe691da1c2a25511f7945b15163a023ca0a4bb564e62859d6",
    "original-javac": "6c39073106b299fbe691da1c2a25511f7945b15163a023ca0a4bb564e62859d6",
    "original-javac-ddc": "a87c1d63eace8523a2c8ad9dff7755ad58b8c8757cefce22d0181d24e410f0a5",
    "original-javac-jadx": "610a07ac65c084924a5b715c2c60ca17cbdf86bbf64d16493825425e8577e76f"
}
ROUTES = ("dx-jadx", "dx-ddc", "javac-ddc")


def plan(records):
    for key, digest in PINS.items():
        require(records[key]["dex"] == digest, "first pass drift")
    result = []
    for label in ("original", "mutant"):
        for route in ROUTES:
            key = label + "-" + route
            require(records[key]["status"] == "PRESERVED", "ineligible baseline")
            result.append((label, key, route.split("-")[-1]))
    return result


def main():
    trial["main"]("Peak")
    doc = json.loads((root / "compiler.json").read_bytes())
    require(doc["revision"] == os.environ["GITHUB_SHA"] and doc["run"] == os.environ["GITHUB_RUN_ID"],
            "run identity")
    devices = command("adb", "devices").splitlines()[1:]
    require(len(devices) == 1 and devices[0].startswith("emulator-") and
            devices[0].split()[-1] == "device", "one emulator")
    adb = ["adb", "-s", devices[0].split()[0]]
    require(command(*adb, "shell", "getprop", "ro.build.fingerprint") == doc["profile"][-1], "emulator")
    env = (Path(os.environ["ANDROID_HOME"]), Path(os.environ["RUNNER_TEMP"]), adb,
           "/data/local/tmp/compiler-" + str(int(doc["run"])))
    for label, key, provider in plan(doc["attempts"]):
        source = (root / key / "input.dex", PINS[key], provider)
        trial["experiment"]("Peak", label, env, doc, root / (key + "-again"),
                            key + "-again", "javac", source)
    require(all(row["status"] != "UNKNOWN" for row in doc["attempts"].values()), "incomplete second pass")


if __name__ == "__main__":
    main()
