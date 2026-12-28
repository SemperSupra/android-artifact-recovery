"""Choose an ART payload only after offline replay of a complete managed trial."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import sys
import zipfile

batch = runpy.run_path(str(Path(__file__).with_name("managed_batch.py")))


def route(observations, sweep=None):
    """Policy on replayed results. Never select the source-informed candidate."""
    if any(observations.get(vm + "-original") != "MATCH" for vm in ("host", "art")):
        return None
    raw = [observations.get(vm + "-recovered") for vm in ("host", "art")]
    if sweep is not None:
        if any(sweep.get(key, {}).get("failed_sequences") != 0 for key in ("original", "assembly")):
            return None
        if observations.get("art-assembly") != "MATCH":
            return None
        failures = sweep.get("recovered", {}).get("failed_sequences")
        if type(failures) is not int or not 0 <= failures <= 84:
            return None
        if raw == ["DIFFERENT", "DIFFERENT"] and failures > 0:
            return "assembly"
        if failures:
            return None
    return "recovered" if raw == ["MATCH", "MATCH"] else None


def select(root, case, revision, run):
    receipt = json.loads((root / "receipt.json").read_bytes())
    trial = batch["replay"](root, case, revision)
    if trial["run"] != run:
        raise ValueError("unexpected workflow run")
    path = route(trial["observations"], trial.get("sweep"))
    if path is None:
        raise ValueError("no supported path")
    target = root / (path + ".jar")
    with zipfile.ZipFile(target) as jar:
        dex = hashlib.sha256(jar.read("classes.dex")).hexdigest()
    jar_digest = batch["sha"](target)
    if jar_digest != receipt["containers"][path] or dex != receipt["dex"][path]:
        raise ValueError("selected payload drift")
    return {"case": case, "revision": revision, "run": run,
            "scope": "observed API 35 x86_64 ART inputs only",
            "raw_verdict": trial["verdict"], "selected": target.name,
            "jar_sha256": jar_digest, "dex_sha256": dex,
            "basis": "raw agreement" if path == "recovered" else "raw divergence and Smali agreement"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=batch["CASES"])
    parser.add_argument("root", type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--run", required=True)
    args = parser.parse_args()
    try:
        result = select(args.root, args.case, args.revision, args.run)
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, zipfile.BadZipFile) as exc:
        print(json.dumps({"selected": None, "status": "UNKNOWN"}))
        print(f"Trial rejected ({type(exc).__name__})", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
