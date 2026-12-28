# Static NDK observation boundary

The manual or path-triggered workflow runs three independent standard
Ubuntu jobs. The Arm64 host checks KVM device presence and access and
looks for an emulator on PATH and in the advertised SDK. It starts no
guest. Tool presence alone cannot establish that an emulator will boot.

Two x86-64 hosts compile the authored C++ payload with Android NDK
27.0.12077973 targeting API 26 for arm64-v8a and x86_64 respectively.
Each static executable must have the expected ELF machine and no dynamic
interpreter. QEMU user mode executes it against the Linux kernel with six
known inputs and a 4097-byte rejection control at two optimization levels.

After checking the GitHub archive digest, supply the independently obtained
run ID and checkout SHA to verify one unpacked report offline.

    python3 -I -B tools/ndk_payload.py arm64-v8a arm64-v8a.json --replay --run "$RUN_ID" --revision "$CHECKOUT_SHA"

The reader checks the recorded outputs against the source reference.
The executable is transient. A successful replay covers the observed
static core only. It cannot certify APK loading, JNI, Bionic shared
library resolution, ART, a system image or a physical device.

## Arm64 layout constraint

The first Arm64 trial aborted before producing a payload observation.
Bionic reported 8-byte TLS alignment where it required at least 64.
The Arm64 build now links a separate 64-byte-aligned thread-local byte.
The observer records the layout object and verifies the PT_TLS alignment
before execution. The payload and stdin driver remain unchanged. This
qualifies only the resulting static link configuration.
