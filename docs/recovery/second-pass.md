# Does a correct first pass survive one more pass?

[The DEX backend trial](https://github.com/SemperSupra/android-artifact-recovery/actions/runs/52472015355)
showed a specific risk on both Peak versions. Raw JADX on dx was correct.
Its rebuilt DEX was byte-identical to the D8 input that lost the update
in another reading. A join on the bytes predicts 70 failures per 84
sequences on another pass. Actually feed each first-pass output back to
the same provider once. Freeze this prediction before execution.

Repeat only Peak under #85. For each of original and mutant, require
the first javac and dx input hashes and corresponding recompiled
hashes from that trial. Feed the exact dx to JADX to D8 output into
JADX again. Compare to the separate D8 to JADX measurement. As controls
feed the correct DDC outputs from dx and D8 to DDC again. Check both
the raw second source and behavior on JVM and ART. Count distinct inputs,
output DEX identities, witnesses and full sequence errors. A tool error
or missing result fails the trial. A measured mismatch is evidence.
Do not recycle the already incorrect first-pass JADX result as truth.

One disposable public Ubuntu job. Same exposed cases, controls, 15 minute
budget and seven-day JSON retention. No iterative changes or third pass.
No general stability, independent review or adoption claim.
