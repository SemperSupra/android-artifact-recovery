# Object comparison on a known JNI release

After #90, run the same x86_64 JNI driver, release, and six payloads
with the same negative input controls on API 35. Preserve both assisted
readers and the original. Add two arms derived from exactly the same
DDC candidate. Change only the body of PayloadStats.hashCode. Reject
source drift and duplicate or absent anchors.

1. Accumulate the five integer fields once each in the order of the
   known constructor after the unsigned value. Predict no object
   discrepancies on these rows.
2. As a sensitivity control, change the corrected integer return by
   one. Predict six object discrepancies and no changed field, string
   or equality observations. The original assisted DDC output should
   disagree on five, with only the empty case matching.

For each arm require the original six values, Java string and the three
equality results on every available row. Independently recompute the
expected Java integer result including 32-bit wraparound. Include
swapped and short inputs. Stop on any unexpected discrepancy, missing
arm, missing row or unknown execution. Bound the job to 20 minutes on a
disposable public Ubuntu runner. Retain the JSON for seven days.

This isolates one observed arithmetic expression on a disclosed release.
The original native library is shared. Matching this object surface cannot
establish binary compatibility, general recovery or independent validation.

## Receipt repeat after review

The first runtime reports retained an input report digest without its
preimage. The input report includes timings specific to each run.
Repeat both jobs and embed the exact JSON record so a reviewer can
check both links offline. Keep all previously observed mismatches.
Require the same results, including the arithmetic control, and keep
the earlier limitation in the record.
