# U1 unoptimized caller training

Use the same NDK and O2 helper as caller-optimization. At O0 repeat
the four disclosed callers and add path_e, a volatile halfword slot
written first from the helper result and again from a separate input.
The second write must be visible in the caller listing. Vary that
input independently across 7 and 32775 at all 16 earlier indices.
Require path_e to follow the replacement, never the first value.

Keep the existing classifier unchanged and record its predictions.
Test a separate O0 reader on the registered frame layouts. Require
a single direct helper call and an unambiguous return sequence. Accept
a direct low-half mask or a halfword store immediately followed by
a signed reload from the same slot. Reject intervening writes, a
different slot, unrelated operands and unexpected frame teardown.
Both readers must abstain on forwarding, replacement and overwrite.

Freeze observations before runtime comparison. Require the exact
rebuild, all numeric results, a differing crossed comparison and
UNKNOWN for missing rows. This training case was designed with access
to earlier listings. It cannot determine the original type or qualify
unseen binaries, Android ART or device behavior.
