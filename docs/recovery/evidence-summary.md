# Evidence summary and confidence semantics

AAR keeps artifact identity, recovered representations, rebuild evidence,
behavioral evidence, UNKNOWNs, and execution requirements separate.

The summary is not a score. It is a compact evidence projection.

Confidence is deliberately coarse and scope-qualified:

- **high** — direct deterministic or observed evidence for the exact narrow claim;
- **unknown** — insufficient evidence for that claim.

A high-confidence statement that a specific exported project failed a specific
Gradle command does not imply high confidence about semantic recovery. Likewise,
a behavioral match applies only to the declared vector and observables.

Missing stages remain explicit UNKNOWN entries rather than disappearing from the
record.

## Attach evidence to the input artifact

Use the original APK for the entire run. Pass `--artifact original.apk` to
`probe_rebuild.py` and `compare_behavior.py` when producing their reports.
The static producer already records the input digest. Keep original and
repair-assisted comparisons in separate files. Never attach a new digest
to historical output whose origin is unknown.

```sh
python3 tools/summarize_recovery_evidence.py \
  --artifact original.apk --artifact-sha256 "$EXPECTED_SHA256" \
  --static static.json --rebuild rebuild.json --behavior raw.json \
  --out summary-raw.json
```

Obtain the expected lowercase SHA-256 from the acquisition record. Use a fresh
output path and consume it only after a zero exit. A mismatched digest, wrong
stage schema or invalid bound status stops the command. An omitted producer
digest leaves the stage UNKNOWN with the report digest and a reason. Missing
stages remain in `unknowns`. A digest supplied without input bytes is DECLARED.
Only a digest checked against input bytes is VERIFIED.

For automation, inspect the claim ID, state, scope, confidence and unknowns.
A zero exit means a summary was produced. It can contain an observed failure
or an unresolved question. For handoff, preserve the summary, producer files,
input identity, tool revisions and exact commands. Check the report hashes
before resuming. Matching producer hashes only establishes consistency of the
declared input. Independent validation must still establish how an export or
observation was obtained and which input vector was exercised.

Run the offline regression checks from the repository root with
`python3 -B -m unittest discover -s tests -p test_summarize_recovery_evidence.py`.
