# Disclosed frame and branch stress

Keep the three readers from 8ebca44 fixed. Reuse the original driver,
helper and 32 ordered pairs from the five-path grid. Only the caller
translation unit changes. Compare O0 and O2 for Arm64 and x86-64.
Freeze predictions on both architectures before the numeric runs.

| Path | Function of helper and second input | Expected extension |
| --- | --- | --- |
| A | Signed low halfword in a changed frame | SIGN16 |
| B | Unsigned low halfword in a changed frame | ZERO16 |
| C | Forward the helper result | UNKNOWN |
| D | Signed helper for 7, signed replacement for 32775 | UNKNOWN |
| E | Signed replacement for 7, signed helper for 32775 | UNKNOWN |

D and E have no unconditional helper attribution. Check both choices
per helper input. Require at least one actual conditional branch in
the two mixed paths per ABI at O0, and compare emitted branches at O2.
Report the observed frames separately. A source conditional can compile
to a select. Require all numeric rows, a reversed choice to differ and
a missing row to give UNKNOWN. Reject false attributions or incorrect
extensions, including after removing helper references. Count misses
as lost coverage. A passed measurement can have zero positive hits.

These are disclosed stress examples. No blind qualification or
generalization claim. Preserve failures and do not tune the readers.

## Separate authorship

The initial contrast uses indexed arrays. A separate Codex agent supplied
independent.cpp from the function contract without the reader, prior
conversation or initial source. It uses a fixed aligned array, a padded
structure, an early return and a conditional destination. This separates
authorship only. Both inputs are disclosed. Check the resulting listings
for overlap with each other and earlier training before counting them.

Run python3 -I -B -m unittest discover -s tests -p test_frame_stress.py
to check the oracle offline. The frame-stress workflow produces one
archive per ABI containing stress.json and independent.json. Inspect
each optimization level separately. In observations, baseline combines
the original readers, flow reports the candidate and removed contains
both answers after removing references. A green check allows UNKNOWN
on every positive. Keep both coverage and control counts visible.

## Changed-index and alias controls

Run selection.cpp alongside both previous sources, with all readers
frozen at c48b1b34. A separate Codex agent designed this disclosed
fixture from the behavioral contract. The integrator corrected C's
return declaration to match the unsigned driver. No reader changes
or blind evaluation are part of this comparison.

A uses XOR and a mask. B selects odd positions. D initializes distinct
helper and replacement slots, then changes the read index for 32775.
E writes the replacement to the helper slot for 7 and another slot
for 32775. A and B have unconditional extension labels. C, D and E
must remain UNKNOWN across both inputs. Require an actual O0 branch
in D, both choices per input, identical numeric results across sources,
no wrong labels and abstention on missing references. Report coverage
even if all positives are missed. Inspect selection.json in each archive
separately from stress.json and independent.json.
