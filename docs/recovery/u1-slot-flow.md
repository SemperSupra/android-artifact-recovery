# Does the returned halfword come from the helper?

In the [authored fixture](../../goldens/caller-volatile/contrast.cpp),
A returns a signed halfword and B an unsigned one. C forwards an
unmodified result. D discards it. E stores the result, then overwrites
the same slot with a replacement argument. A final sign-extending load
alone cannot distinguish A from E.

The [experiment](../../goldens/caller-volatile/FLOW.md) measures a separate
reader on straight-line calls in a small set of known stack frames.
It tracks the helper's low halfword through supported registers and
aligned stack locations. Unsupported frames, missing references and
ambiguous writes must yield UNKNOWN. The result describes caller use.
The original source type and applicability to other binaries remain open.

## Reproduce the comparison

Run these commands from the repository root with Python 3.

    python3 -I -B -m unittest discover -s tests -p test_slot_flow.py
    python3 -I -B -m unittest discover -s tests -p test_caller_grid.py

For the native trial, run the [overwrite grid workflow](../../.github/workflows/caller-grid.yml)
on a reviewed revision. It uses two public Linux builders and two
comparison jobs. Only the supplied sources are inputs. It does not need
an APK, Android account or guest. Record the run ID and commit before
downloading the two seven-day artifacts. With the GitHub CLI, substitute
the actual run ID for RUN_ID below.

    gh run download RUN_ID -n grid-arm64-v8a -D results/arm
    gh run download RUN_ID -n grid-x86_64 -D results/x86

## Interpret one artifact directory

| File | Meaning |
| --- | --- |
| grid.json | Original callers at four optimization levels |
| alternate.json | Same source with the alternate caller compiler |
| volatile.json | Changed halfword storage for A and B |
| slot-flow.json | Candidate answers, input digests, summary and answer digest |

The two build jobs seal predictions before the QEMU comparisons.
The comparison jobs rebuild the objects and require the same predictions.
The digest checks consistency. It cannot certify independent custody.

Read summary.volatile.hits and positives for build counts. Use unique_hits
and unique_positives for distinct normalized listings within that ABI.
Repeated builds are correlated. Never add the alternate compiler as new
examples without checking the listing digests. Workflow success allows
abstentions on positive inputs.

For each level and path, compare answers.volatile with the uses and o0
fields of volatile.json. Check the label and the removed-reference
control separately. A and B expect SIGN16 and ZERO16 respectively.
C, D, E and every removed-reference control expect UNKNOWN. Missing
records are incomplete evidence. Preserve the raw baseline results
alongside experimental predictions.

The driver supplies 32 input pairs per build. Compare the numeric rows
with the arithmetic oracle, including the swapped and missing controls.
Here zero extension and forwarding give the same numbers. A numeric
match alone cannot identify B. This trial uses QEMU user mode and
disclosed training examples. Android ART and unseen cases are outside
its scope.
