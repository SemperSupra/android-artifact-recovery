# Independent Java recovery trials

Use **Independent Java recovery batches** for twelve source-known checks.
Each Linux runner gets one case, one API 35 x86-64 emulator and its own
evidence artifact. Up to twelve jobs run concurrently. A failed or delayed
case leaves the others running. No job consumes another case's outputs.

| Case | Observable | Boundary inputs |
|---|---|---|
| Month | Days in a calendar month | Leap centuries, invalid months, years 1 and 9999 |
| Streak | Longest repeated decimal digit run | Zero, negative input, interior runs, 32-bit upper bound |
| Fare | Charge in cents | Free period, quarter-hour rounding, cap and invalid duration |
| Clock | Minute of day | Negative times and multiples of 1440 |
| Bins | Number of 24-unit bins | Exact fills, empty and invalid quantities |
| Clamp | Saturation to a signed byte | Both limits and 32-bit extremes |
| Ticket | Zone tariff and cap | Free period, grouped switch cases, invalid zones |
| Turns | Decimal direction changes | Plateaus, alternating digits, monotone input |
| Ratio | Integer division and typed catches | Negative argument, zero divisor, truncation |
| Ledger | Balance carried across calls | Floor and ceiling |
| Peak | Highest value since zero | Negative input and explicit reset |
| Series | Consecutive positive inputs | Breaks at zero and negative input |

Each job compiles Java 8 bytecode and D8 release DEX, gives JADX only the
original DEX, then compiles the untouched recovered Java on an isolated
classpath. A separate reflection driver runs each implementation on both
the host JVM and Android ART. The driver receives inputs only. The runner
checks ordered input and output pairs against an independent Python calculation.
Month, Streak and Fare retain 16 fixed inputs each.

The other nine cases each combine eight boundaries with 16 distinct
held-out inputs sampled from -2000 through 2000 after compilation. The
receipt seed reproduces those inputs. Only the sampled values are held
out during compilation. The algorithms and boundary examples are public.

Each sampled case also compiles a separate incorrect implementation. Clock
wraps zero to 1440, Bins adds a bin for positive exact fills and Clamp
saturates high values to 126. Ticket overcharges zone one, Turns counts
each reversal twice and Ratio changes only the zero-divisor catch result.
With identical inputs on both runtimes, the
mutant must exit successfully, differ from the original and match the
predicted faulty rows exactly. Missing rows and crashes cannot pass as
successful fault detection.

Ledger, Peak and Series each delegate to a separate mutable class. Both
classes come from the same DEX. The recovered build compiles both raw
Java files together. Each faulty implementation discards its state after
every call. Each reset control starts a fresh JVM or ART process with the
last 21 inputs only. DIFFERENT compares those outputs with the same 21
inputs after three prior calls. The checker also requires an exact match
to the fresh-state calculation. This exercises process-local state only.

The reversed control must report DIFFERENT relative to the original order
and match the exact reversed observations. This tests ordering. The missing
control must report UNKNOWN and preserve the first 15 or 23 rows.
A failed process cannot pass as a missing observation.

## Peak is a negative recovery fixture

In two runs with JADX 1.5.6 the raw PeakMemory helper compiled but left
the greater-than branch empty. The first input 5 produced 0 on both
runtimes. Every subsequent raw result was also zero. The job reports
**DIFFERENT** for raw recovery and checks the exact faulty DEX digest
and output sequence. A successful job means the experiment reproduced
this discrepancy. Any change, including a future fix, requires review.

A separate, source-informed candidate inserts the missing assignment
in a copy. Both raw files remain intact. The candidate must match every
normal and fresh-process output. Only the original and candidate show
the expected Peak state transition. The raw reset verdict compares
against the original warm history and cannot establish raw state retention.

## Independent DEX comparison and short sequences

Ledger, Peak and Series also wrap the original DEX in a minimal APK.
Apktool disassembles and rebuilds both classes before Java decompilation.
The assembly path runs the resulting DEX on ART. It uses neither the
recovered Java nor the source-informed repair. Check the Smali digests
and DEX comparison before describing the extent of the transformation.

For each implementation the runner enumerates all 84 sequences of length
one through three over -1, 0, 1 and 2. A verified reset input precedes
each sequence (-30 for Ledger and zero otherwise). Each path records 312
outputs including those reset calls. The comparison counts each failing
sequence once and selects the first differing prefix in length order.
Any such prefix must reproduce in a fresh process. Missing rows, failed
resets and incomplete execution invalidate the trial. A clean sweep only
covers this finite domain. The full trial also tests sampled sequences
and fresh-process suffixes.

## Choose the tested ART payload

The job records a selection without changing or executing the selected file.
After verifying the GitHub archive digest, use a matching trusted checkout
and supply the independently obtained run ID and checkout SHA. For example,

    python3 -I -B tools/select_managed.py Peak ./managed-Peak --revision "$CHECKOUT_SHA" --run "$RUN_ID"

The selector first replays the complete trial, including controls and file
identities. Raw agreement selects recovered.jar. A confirmed raw difference
on both runtimes and a failing raw sequence sweep allow assembly.jar only
when the Smali outputs agree on all tested paths. A missing or inconsistent
trial exits nonzero with no selection. Peak retains its DIFFERENT verdict.
The separate source-informed candidate is never eligible. The JSON names
the selected JAR and binds both JAR and DEX hashes. This choice is scoped
to recorded inputs on API 35 x86_64 ART and grants no deployment authority.

## Recheck one batch

Unpack the managed-CASE artifact into an empty directory. From a matching
public checkout, supply the checkout step's Git SHA, normally a synthetic
merge commit for a pull request. For example, for Month run

    python3 -I -B tools/managed_batch.py Month --replay ./managed-Month --revision "$CHECKOUT_SHA"

The reader prints JSON and exits zero only after checking the case-specific verdict, source and driver
identities, both host and ART observations, device hashes, JAR and DEX bytes,
the untouched Java file and control outcomes. It never executes a downloaded
file. Preserve the artifact digest, URL, revision and receipt for handoff.

On a failed job, inspect the first failed step and any partial receipt. A
resource gate before execution leaves behavior unknown. Keep outcomes by
case. An identical DEX digest can occur after recompilation. Neither digest
equality nor a finite sample establishes general semantic equivalence.
Published sample seeds and boundary inputs are calibration data. Draw a
fresh sample for each new trial.
