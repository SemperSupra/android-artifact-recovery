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
