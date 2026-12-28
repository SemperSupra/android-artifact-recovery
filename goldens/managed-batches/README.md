# Independent Java recovery trials

Use **Independent Java recovery batches** for three source-known checks.
Each Linux runner gets one case, one API 35 x86-64 emulator and its own
evidence artifact. Up to three jobs run concurrently. A failed or delayed
case leaves the other two running. No job consumes another case's outputs.

| Case | Observable | Boundary inputs |
|---|---|---|
| Month | Days in a calendar month | Leap centuries, invalid months, years 1 and 9999 |
| Streak | Longest repeated decimal digit run | Zero, negative input, interior runs, 32-bit upper bound |
| Fare | Charge in cents | Free period, quarter-hour rounding, cap and invalid duration |

Each job compiles Java 8 bytecode and D8 release DEX, gives JADX only the
original DEX, then compiles the untouched recovered Java on an isolated
classpath. A separate reflection driver runs each implementation on both
the host JVM and Android ART. The driver receives inputs only. The runner
checks 16 ordered input and output pairs per implementation per runtime
against an independent Python calculation.

The reversed control must report DIFFERENT relative to the original order
and match the exact reversed observations. This tests ordering. The missing
control must report UNKNOWN and preserve all 15 expected prefix rows. A
failed process cannot pass as a missing observation.

## Recheck one batch

Unpack the managed-CASE artifact into an empty directory. From a matching
public checkout, supply the checkout step's Git SHA, normally a synthetic
merge commit for a pull request. For example, for Month run

    python3 -I -B tools/managed_batch.py Month --replay ./managed-Month --revision "$CHECKOUT_SHA"

The reader prints JSON and exits zero only after checking source and driver
identities, both host and ART observations, device hashes, JAR and DEX bytes,
the untouched Java file and control outcomes. It never executes a downloaded
file. Preserve the artifact digest, URL, revision and receipt for handoff.

On a failed job, inspect the first failed step and any partial receipt. A
resource gate before execution leaves behavior unknown. Keep outcomes by
case. An identical DEX digest can occur after recompilation. Neither digest
equality nor a finite sample establishes general semantic equivalence.
These cases are public calibration inputs. They are unsuitable as unseen
holdouts.
