# Raw source transfer to the Android builds

The [ordinary static job](https://github.com/SemperSupra/android-artifact-recovery/actions/runs/52473720028)
produced both Kotlin and JNI APK representations with partial JADX results.
Does the success of the other reader on small arithmetic inputs predict
compilable application classes on these public builds? No such assumption.

Build both public goldens at a2341e1 in separate disposable jobs. Require
the same DEX hashes as the static run. Use exactly one DEX per APK. Keep
the APK hashes as additional context. Feed identical bytes to the two
pinned source readers (DDC 0.1.35 and JADX 1.5.6 with bad code visible
and no imports). Record tool exits independently of source availability.
Use only the named application files GoldenRecordFingerprint for Kotlin
and NativePayloadStats plus PayloadStats for JNI. No R, reconstructed
stdlib or generated source edits. Check sources and diagnostics on
javac 17 with Kotlin stdlib 2.0.21 and JetBrains annotations. No original
class on the candidate compilation path.

A raw compile failure is an observation with behavior UNKNOWN. Missing
files leave that stage UNKNOWN. Preserve counts and first diagnostic keys.
For Kotlin only, if raw classes compile, use the existing fingerprint
harness with a separate source-built oracle. Require exact output. No JNI
execution or inferred native behavior. A successful job means evidence
was collected. An absent tool, wrong DEX, timeout or harness infrastructure
failure fails the job. Keep the existing assisted result separate.

Two standard public Ubuntu jobs, 15 minutes each. Small JSON receipts only
for seven days. No private inputs, provider promotion or external target.
