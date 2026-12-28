# Disclosed overwrite experiment

Reuse the five published callers without modification. Compare the two
existing readers on the same listing without telling either the build
level. Register O0, O1, O2 and Oz on x86-64 and Arm64 with the helper
fixed at O2. Freeze both architectures before the numeric comparison.

A single non-abstaining label may stand. Agreement counts once.
A disagreement is a failed check. Count abstentions on signed A and
unsigned B as misses. Require UNKNOWN for forwarding C, replacement D
and volatile overwrite E from both readers. Remove relocations and
require abstention on every path. Require exactly one original helper
reference per path. Preserve the O0 same-slot check. Make no claim
about optimized storage layout based on the numeric result alone.

Require all 32 input pairs to agree with the arithmetic oracle, swapping
the last outputs between replacement pairs to differ and a missing row
to remain unknown. Report distinct caller objects separately. These
are correlated training measurements, not new independent examples.
