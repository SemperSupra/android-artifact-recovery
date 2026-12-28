# Disclosed U1 slot tracking experiment

Freeze the existing readers and compare a separate candidate on all
five paths in the grid, alternate compiler and volatile builds. Use
only normalized instructions and ABI. Do not select rules by path,
compiler or optimization level. Scope is the authored, straight-line
fixture with a single supplied helper relocation and known frames.

Track the helper's low halfword through registers and aligned stack
slots. Distinguish the extension that reaches the return register.
Abstain on a missing or ambiguous reference, unsupported operation,
unknown source, overwritten slot or inconclusive result. Test an
overwritten slot even with the same frame and a plausible final load.

Freeze answers before numeric comparison, then repeat against rebuilt
objects. Require zero false labels and zero control attributions, and
abstention after removing every relocation. Report misses separately.
Compare against the existing 16/16 original and 3/16 volatile positives.
Deduplicate by normalized listing within ABI. This is disclosed training,
not a new holdout, an Android runtime claim or a source type inference.
