# Signature comparison after the application compile failures

Register before the first measurement. At #88 both raw Java outputs
failed on each of the two release builds. The names alone cannot tell
us which declarations the compiler intended. Check the same APKs,
DEX bytes and Java outputs as run 52475006722. Keep every failure.

On the public GoldenRecordFingerprint.Result and PayloadStats data
classes compare three readings per property. Read JVM signatures with
[Kotlin metadata 2.0.21](https://kotlinlang.org/docs/metadata-jvm.html)
on source-built class files, independently enumerate the reflected JVM
methods without initializing the class, and read the SDK DEX method
headers. Require unique owners, names and descriptors for all four and
six getters. Stop that mapping on absent metadata or an ambiguous method.
Use wrong owner, missing, duplicate and changed descriptor controls.
Keep the unsigned getter's full JVM name. Count shortened aliases as
unresolved. Metadata is a reference available on these known builds.
This cannot qualify recovery of stripped metadata.

Capture the diagnostic keys and referenced source lines for the same
failed javac input. Keep only the declared application files and the
small signature observations in JSON. Do not copy library implementations.
Separate missing references and repeated declarations. Never infer
runnable behavior from these observations. No source patches, native
execution or external APK. Same public Ubuntu jobs, maximum 15 minutes
each, seven days of JSON.

Review clarification after the first run. Only the property probe
enumerates the mapped classes without initializing them. Rebuilding
the preceding baseline executes the source-owned Kotlin reference
on the JVM. Keep that result separate from the failed raw candidates.
