# Correct the reader exit contract before repeating the APK comparison

Keep [52474523476](https://github.com/SemperSupra/android-artifact-recovery/actions/runs/52474523476).
The first Kotlin job returned one DDC result. The subsequent combined
reader and identity gate stopped before reporting a JADX result. That
record does not say which part of the gate failed. Preserve it as UNKNOWN.

The [pinned JADX CLI](https://github.com/skylot/jadx/blob/v1.5.6/jadx-cli/src/main/java/jadx/cli/JadxCLI.java#L84-L92)
returns 3 for a completed save with errors. In the prior ordinary static
workflow both releases had this status and ten reported errors each.
The original comparison admitted codes 1 and 2, which can mean argument
or load failures, and excluded 3. Correct this experiment only.

Register one corrected pair. Check DEX identity separately and keep the
provider exit, count and status. Admit 3 as PARTIAL for JADX only with
a positive final diagnostic count and actual output. Reject all other
nonzero codes, including 1 and 2. Compare only the original declared
application files. Count repeated no-argument Java getter names per file
to help interpret compiler diagnostics. Such a text count alone cannot
establish duplicate declarations in the same scope or explain every
failure. Keep the first evidence and the existing [plan](apk-transfer.md).
Same budgets. No source repair, filtering of errors or change to the
production reader.
