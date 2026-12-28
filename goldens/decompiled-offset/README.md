# U1 decompiler training protocol

This disclosed training run uses the already published U1 ring offset.
It is ineligible as a holdout. Compile the isolated unsigned helper at
O2 for Android API 26 x86-64 and Arm64 with NDK 27.0.12077973. Preserve
the relocatable object digest and the raw Ghidra 12.1.4 pseudocode.
The entry point is supplied. No helper discovery claim is possible.

Before evaluating either build, use the unmodified parser from public
commit 97a6a38d5097db2f412a4c3f5ee99f0a9c7c780b. Record two separate
results per architecture.

* Inferred types. Replace only the known function identifier with
  FUN_1100 for the existing parser grammar.
* Supplied types. In addition, restore the registered uint return and
  parameter types only for a single integer parameter named param_1.
  Do not rewrite the expression. This arm uses source knowledge.

A rejected expression is UNKNOWN. A parseable expression must match
all 14 U1 observations from a static QEMU user-mode run linked to a
byte-identical object. A different stride must differ and a missing
observation must be unknown. Preserve any disagreement. Neither a
successful pipeline nor supplied types qualify inferred semantics.
The training protocol does not exercise Android ART, JNI or a device.

## Follow-up training after observing both abstentions

[The first run](https://github.com/SemperSupra/android-artifact-recovery/actions/runs/52290221971)
returned UNKNOWN for both profiles on both architectures. Arm64 had a
mixed declaration and a C unsigned literal suffix. x86-64 had a short
declaration. Retain all four results unchanged.

Add one separately labeled training profile, unsigned_literals. Start
from the supplied 32-bit signature only. Accept one return expression
in unsigned arithmetic with a parameter, 32-bit hexadecimal constants,
addition, multiplication and bitwise AND. Drop only the U or u suffix
on bounded hexadecimal literals before handing the expression to the
unchanged parser. Reject shorter types, casts, signed constants, wider
suffixes, unsupported operators and additional statements. A result here
can only support this supplied-type training case. The profile was
designed after reading the training output. It is not a blind test.
