# Disclosed U1 volatile halfword contrast

Change only A and B in the original five-path translation unit. Require
a volatile signed or unsigned halfword round trip after the helper.
Keep C (forward), D (replace) and E (overwrite the volatile slot).
Reuse the same driver, 32 input pairs, helper and fixed readers. Use
NDK 27.0.12077973 on Arm64 and x86-64 at O0, O1, O2 and Oz. Run the
unmodified grid as the concurrent control. Freeze before execution.

Count SIGN16 for A and ZERO16 for B. Report UNKNOWN as a miss, including
when every positive is missed. Reject incorrect extensions, conflicts,
control attributions, missing observations, numeric disagreements or
attribution after removal of relocations. Require changed caller object
and distinct A and B listings per paired build. Count unique listings
separately after suppressing call addresses and function labels.
Do not update either reader in response to this experiment.

Unsigned extension and forwarding agree numerically for this helper.
Only instruction evidence can separate them here. A successful workflow
reports measurement integrity, not a threshold for coverage.
