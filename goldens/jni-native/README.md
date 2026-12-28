# Golden JNI/native workload

This source-known Android workload exercises a native C++ analysis routine
through JNI while remaining deterministic and small enough for recovery
experiments.

The workload computes six observable properties over an arbitrary byte payload:

- FNV-1a 64-bit fingerprint;
- payload length;
- zero-byte count;
- printable ASCII count;
- longest identical-byte run;
- distinct-byte count.

The same C++ core is compiled in two ways:

1. a host executable used as an independent behavioral oracle;
2. an Android shared library embedded in an APK for both `arm64-v8a` and
   `x86_64`.

This gives AAR a source-known target containing:

- Kotlin/JNI boundary code;
- ELF native code;
- two Android ABI builds from the same semantics;
- loops, branches, fixed-width arithmetic, table state, and structured output;
- a deterministic cross-build test vector.

A successful build is not by itself semantic recovery. Later AAR stages recover
the DEX/JNI/native correspondence and compare recovered behavior to the oracle.

## Run the Linux observation experiment

On x86-64 Linux, use Python 3, GNU C++ with static libraries, QEMU user mode
and the GNU AArch64 cross compiler. On Ubuntu 24.04 the additional packages
are g++-aarch64-linux-gnu and qemu-user. No guest image or device is needed.

    python3 -I -B tools/qualify_native_observations.py --out out/x86.json
    python3 -I -B tools/qualify_native_observations.py --aarch64 --out out/arm.json

Run both commands from the repository root with fresh output paths. The
driver reads up to 4096 bytes on standard input and emits the six fields in
the order above. Each run compares six vectors at two optimization levels
against a Python reference. The x86-64 run also compares the same binary on
the host and under emulation. The AArch64 run uses emulation only.

A successful command requires every observation to match, a deliberately
crossed observation to differ and missing, empty and failed observations to
remain UNKNOWN. The JSON includes source, tool, binary and vector digests,
compiler flags, original outputs, return codes and individual verdicts.
If a command fails, inspect stderr and any receipt from that invocation.
Never substitute a previous report for a missing one.

This exercise covers only the Linux C++ source on these vectors. Android
linking, ART, JNI calls, device behavior and recovery accuracy remain open.
The distribution QEMU version is recorded per run. It does not qualify a
separate pinned runtime.

## Native and emulated Linux comparison

The matrix runs three independent standard Ubuntu jobs. The x86 and arm
jobs each compare a native static executable to the same executable under
QEMU user mode. The cross job builds AArch64 on x86-64 and uses QEMU only.
On AArch64 Linux use --native-arm with the observer. Manual dispatch
defaults to the original two reports. Enable the matrix input for all three.

Verify GitHub archive digests first. Put x86.json, arm.json and cross.json
from the same matrix in one directory. Supply the numeric run and full
checkout SHA independently, including the synthetic merge SHA for a PR.

    python3 -I -B tools/replay_native_matrix.py ./reports --run "$RUN_ID" --revision "$CHECKOUT_SHA"

The reader checks source and vector identities, host and target, optimization
levels, complete observations, controls and same-binary pairing within each
native job. It emits a consumer summary and returns nonzero with UNKNOWN
for incomplete or inconsistent evidence. Linux agreement across these 60
observations cannot establish Android ARM64, device or joined CRE behavior.
