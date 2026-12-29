# Change the DEX producer after a compiler collision

In [the ECJ trial](https://github.com/SemperSupra/android-artifact-recovery/actions/runs/52470931445),
each ECJ input and corresponding javac input converged to identical DEX
through D8. Six distinct DEX, zero new instruction bodies in the paired
comparison. Both Peak versions lost the nonzero update in raw JADX.

Predeclare a third route. Feed the exact javac class bytes to the
[AOSP dx implementation distributed as dalvik-dx](https://github.com/JakeWharton/dalvik-dx)
14.0.0_r21. Keep the two D8 baselines in each job, the same driver,
JVM verification, emulator, changed implementations, 84 sequences,
witnesses and raw source providers. Compile all emitted Java through
the same javac and D8. No provider patches or selection.

Report distinct bytes and instructions separately. Compare the helper
step body and outer entry point across producers. Inspect whether a
changed instruction layout changes the Peak errors. Keep shared DEX
deduplicated. A difference from the particular input is an observation.
Missing or partial evidence fails the job. No independent distribution,
software equivalence, or producer quality claim. Restrict execution to
the disclosed public arithmetic pairs. Three standard Ubuntu jobs, at
most 15 minutes each. Retain small JSON observations for seven days.
