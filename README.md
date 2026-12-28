# Android Artifact Recovery (AAR)

Public build, recovery, qualification, and deployment plane for **Android Artifact Recovery: DEX, Native, Spelunking & Golden Workloads**.

This repository contains the public-safe reusable implementation: artifact discovery, DEX/native/runtime recovery adapters, golden workloads, environment spelunkers, schemas, validators, and reproducible build/qualification workflows.

It is **not** the authoritative project workset, a mirror of arbitrary APKs, a private corpus store, or an Agent Dispatch task database.

## Authority boundary

- Project intent, experiments, private corpus references, findings, and promotion decisions live in `SemperSupra/android-artifact-recovery-private`.
- Reusable execution and qualification may use `SemperSupra/agent-dispatch`; Agent Dispatch does not own AAR work semantics.
- Eligible large immutable artifacts may use `SemperSupra/model-artifact-foundry`; restricted or redistribution-uncertain bytes must remain outside this public repository.
- Git stores code, schemas, small evidence, manifests, and public-safe golden sources—not downloaded APK corpora or large derived binaries.

## Start with a known input

1. Run the offline [evidence checks](docs/recovery/evidence-summary.md).
2. Choose the [Kotlin end-to-end example](docs/recovery/kotlin-golden-e2e.md)
   for managed code or the [native observation example](goldens/jni-native/README.md)
   for host and emulated Linux observations. Compare [static NDK builds](docs/ndk-payload.md)
   under QEMU user mode. The [U1 caller experiment](docs/recovery/u1-slot-flow.md)
   shows how to compare two frozen readers with an experimental one.
   Use the [Android ART replay](docs/recovery/art-payload.md)
   to check reassembled DEX and JNI calls on an emulator. For Java source
   recovery, try the [twelve independent batches](goldens/managed-batches/README.md).
3. For an authorized archive, start with [artifact characterization](docs/recovery/artifact-characterization.md).
   Review skipped inputs and limits before selecting a recovery step.

Use the JSON output for automation. Read each claim with its scope and
unknowns. Preserve exact inputs and report digests for a handoff. Agents
should read [AGENTS.md](AGENTS.md) and [CURRENT_TASK.md](CURRENT_TASK.md)
before acting. A successful build alone cannot establish recovered behavior.
