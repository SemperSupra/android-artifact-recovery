# Android selection of the #84 phrase

Rebuild the four public resource tables for minimum 32 in #84. Require
the same SDK compiler and table digests. Relink the same compiled resources
with a minimal self-instrumenting manifest. Sign the test container on
the disposable runner with a throwaway test key. Require unchanged
resources.arsc after relinking and signing. The APK will differ. Use only
this job's new emulator, no permissions or external apps. Never change
the device locale. No installed package survives the runner.

Query one new configuration context for each of the 12 explicit languages
or regions (including both Chinese regions and Latin Serbian), an
English default, and an absent Italian locale. Require the exact phrase,
shared string and first default-only string on APIs 32 and 35. Predict
exactly two changed primary selections when the Simplified and Traditional
Chinese values exchange. Verify all configurations against the original
source as well as against the actual variant. Check dense and sparse
results independently, including 12 sparse type flags on each sparse arm.

Record other choices separately for zh-HK, zh-SG, a Serbian Cyrillic
request, and lists with an absent language before German or Japanese.
These are exploratory. Do not silently use the first requested locale
as evidence of the selected value. Require complete observations and
flag any layout discrepancy. A missing locale or partial capture means
incomplete evidence.

Use two independent public Ubuntu jobs with a 20 minute ceiling each.
Keep JSON observations for seven days, including partial results. No
general multilingual support claim, OEM devices or application UI tests.
