# Disclosed paired trials

Freeze the existing readers, historical negative and controls at 77037eb.
No new default, external app, blind score or generalization claim.

## Managed

Change only the raw JADX path from 1.5.6 to 1.5.7. Use the same input DEX,
driver, Java 17 and D8 processes' toolchain, device profile (API 35 x86_64),
vectors and fresh processes per case. Check both ZIP identities before
extraction. Keep the original replay, including the deliberate raw Peak
failure, unchanged. Score the new raw Java and DEX against original results
on the host and ART. Do not repair the new output. Keep Smali and patched
output separate. Require the reversed and missing input controls and
baseline mutants. Compare stateful fresh suffixes and all 84 short sequences,
including a fresh failing witness where present. Report missing executions
as unknown. Preserve regressions across all eleven other fixtures.

A useful Peak change reduces its 70 failing sequences without introducing
a newly wrong result. A full fix needs zero failures and agreement on the
other original observations. Identical failure is no improvement. Limit to
one standard public job per case, four at once, 15 minutes each.

## Native

Use x86_64 NDK 27.0.12077973 at O0. Preserve the selection source and
compile variants separately. For D the original reads the helper when
n equals 7 and replacement otherwise. For E the replacement overwrites
the helper when n equals 7 and misses it otherwise. Invert only the two
predicates for the contrast. In the positive, copy the stored helper
halfword instead of storing n. Both results should then equal the signed
helper for both input classes. Require unchanged frame, retained branch,
resolved forward instruction targets and one helper reference. Remove
the reference only from a listing and require abstention. Preserve
addresses, object and binary identities, 32 numeric rows per build and
all other columns. Unsupported structure or lost controls preclude a
claim. One standard public job, 10 minutes. QEMU user mode only.
