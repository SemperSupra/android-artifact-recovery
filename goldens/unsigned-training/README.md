# Unsigned training case U1

This is a disclosed training fixture. It models converting a counter to
a wrapped byte offset for a 12-byte record with a 40-byte header in
a 64 KiB ring. Arithmetic is unsigned 32-bit. Retain the low 16 bits.
Use a separately written C++ implementation and a hand-authored
pseudocode input. Neither is output from a decompiler.

Freeze the parser from public commit 97a6a38d5097db2f412a4c3f5ee99f0a9c7c780b
at tools/recover_ndk_jni_semantics_v0.py, SHA-256
bc94bc62787c76adfcfff6c5ef8a1821580fc5cac0d9e456a08c3dfc5b383b26.
The parser receives only the anonymous expression. Reject signed and
mixed declarations and a second statement. Do not repair or tune the
parser on any previous holdout.

Compare the frozen expression against independent static NDK builds
at O0 and O2 for x86_64 and arm64-v8a under QEMU user mode. Include
zero, one, the 5457 to 5458 wrap, the signed boundary and UINT32_MAX.
Require an incorrect stride to differ and missing observations to remain
unknown. Fail on missing evidence, unsupported expressions or any
mismatch. This checks only this expression and the evaluation procedure.
It cannot qualify decompilation, unseen inputs, JNI, ART or a device.
