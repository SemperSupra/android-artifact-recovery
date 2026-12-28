# U1 optimization and discarded return values

This disclosed training study reuses the caller-width helper and three
callers. Vary only the caller optimization at O0, O1, O2 and Oz on
Android API 26 NDK x86-64 and Arm64. Keep the helper and driver at O2,
compile separately without LTO and require the helper object to match
the earlier training evidence. Use the existing caller classifier as is.

A fourth caller invokes the same external helper and discards its result.
It sign-extends the low half of a separate input instead. Keep the call
visible in the listing. Changing that input while holding the helper
argument fixed must change the returned value. Neither this caller nor
the direct forwarder should yield evidence of helper return extension.

Record classification before runtime comparison. Require identical
rebuilt objects and listings. Compare the 16 earlier indices, each with
two replacement values sharing their low 15 bits. Require full numeric
agreement and both control abstentions. Report any missed positive as
UNKNOWN and fail on an incorrect positive. Require both positives at O2.
Do not promote other optimization levels solely because execution agrees.
No unseen evaluation or Android guest is involved.
