# Application behavior after explicit source assistance

Predeclare before the comparison. The [signature study](https://github.com/SemperSupra/android-artifact-recovery/actions/runs/52479034032)
matched all ten data class getters. DDC produced three javac errors on
the JNI pair and twelve on the Kotlin file. Eight Kotlin errors refer to
generated lambda classes that the original file selection excluded.
Raw JADX also failed compilation. Do not rewrite these outcomes.

Build the same two public APKs. Repeat the pinned input and signature
checks first. Hold the original APK, DEX, source, native library and
driver identities. Require each declared substitution exactly once and
reject drift. Compile only the candidate sources and pinned dependencies.
Keep compile errors and abstentions. A compilation failure is an
observation. A missing oracle or wrong input stops the trial.

* Kotlin. Use the existing JADX repair unchanged. For DDC, first test
  including only the eight named generated classes if available from
  that reader. Keep this unedited result. Separately expand the six
  known default-parameter calls and the checked exception declaration.
  No original application class on the candidate build path. Compare
  canonical text, digest, count and distinct keys against source on the
  JVM and original DEX on Android ART. Include empty, ignored, repeated,
  reordered, Unicode and whitespace cases plus reversed and short controls.
* JNI. Test DDC and JADX separately. Expand the three ULong helper
  references to bit-preserving construction, Long.hashCode and unsigned
  decimal rendering. In JADX, rename only the six functions explicitly
  labeled component getters so the actual getters stay distinct. Do
  not change the DDC data class arithmetic. We predict its reassigned
  hashCode local can produce a wrong result even if the six payload
  fields are correct. Test those fields on all six previous ART payloads,
  crossed and missing controls, Java data class hashCode, string rendering
  and equality with a second instance. Preserve the observed unsigned
  getter name. A spelling difference precludes exact JVM API equivalence.

Both jobs use a disposable public Ubuntu runner and one API 35 x86_64
emulator, with a 20 minute ceiling each. Use the original x86_64 library.
No device installation. Save small JSON reports for seven days. No
automated repair of arbitrary files or claim about other releases.
