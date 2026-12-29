# Follow-up after the API 26 resource comparison

Keep the [first failure](https://github.com/SemperSupra/android-artifact-recovery/actions/runs/52471206468).
At b78994c both readers matched every row but both layouts had zero
sparse flags and byte-identical tables for each input. A successful
decode could not establish sparse coverage. Do not retry that job.

The Android 15 [table writer](https://github.com/aosp-mirror/platform_frameworks_base/blob/android-15.0.0_r1/tools/aapt2/format/binary/TableFlattener.cpp)
uses a [minimum SDK threshold of 32](https://github.com/aosp-mirror/platform_frameworks_base/blob/android-15.0.0_r1/tools/aapt2/SdkConstants.h)
for ordinary sparse encoding with an explicit minimum. Test that boundary
with this build instead of assuming its implementation matches the source.

Register two paired jobs for min SDK 31 and 32. In each, use both link
modes on the same strings and on the same two-row exchange. Keep the
version, CLI flag, source, two readers, negative check, time and artifact
limits from the [original experiment](resource-probe.md). Expect zero
sparse flags and identical paired tables at 31. At 32 expect exactly
12 sparse type chunks only with the flag and different paired tables.
Require 13 total string type chunks in each package. Every reading still
needs all 90 explicit values. Fail on any contrary observation and
preserve the receipts. No forced encoding or rewritten target data.
