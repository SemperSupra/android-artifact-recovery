# U1 caller width training

Question: can an observer tell how each caller uses the low 16 bits
of the same U1 helper result? This disclosed fixture is never a holdout.
Use the unchanged helper from goldens/decompiled-offset in a separate
translation unit. Compile without LTO at O2, NDK 27.0.12077973, Android
API 26 for x86-64 and Arm64.

Freeze observations of the caller object before the comparison jobs.
Use neutral labels. Require a call relocation to record_offset and
evidence of sign or zero extension of the return register. A direct
forwarder is UNKNOWN even when its output matches the zero extension.
Reject missing and conflicting evidence. Do not infer the original
source signature from a caller's choice.

Recompile the exact caller object in an independent job, check its
digest and link a static driver. Use QEMU user mode with the existing
14 U1 values plus indices 2727 and 2728 around the sign boundary.
Require 16 complete rows. Only 2728 and 5457 should separate signed
and unsigned results. Swapping the two interpretations must disagree.
Both targets must be reported separately. This measures authored static
code, without JNI, Android ART or device execution.

[First observation](https://github.com/SemperSupra/android-artifact-recovery/actions/runs/52294222736)
passed Arm64 but failed x86-64. The x86-64 reader missed cwtl, the
implicit AX to EAX sign extension. Preserve its UNKNOWN and the native
rows. The subsequent training reader recognizes that instruction while
rejecting byte and 64-bit variants. Keep the helper signature unresolved
by this experiment.
