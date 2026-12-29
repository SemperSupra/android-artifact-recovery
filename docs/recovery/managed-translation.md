# Can JVM bytecode preserve an Android state update?

Disclosed source-owned experiment against public main c68a026. Keep the
baseline reader and all selection rules frozen. No third-party apps.
Use one disposable Ubuntu runner each for Peak, Series and Ledger, in
parallel, at most 15 minutes each. Keep JSON only for seven days.

## Prediction and falsifier

Raw JADX 1.5.6 on Peak loses the nonzero update. It should still miss
70/84 short sequences, with the separate Smali path missing none.
Both direct DEX to JVM translators might preserve the update without
a source edit. Check the original DEX and a changed implementation
that uses fresh state on every call. A candidate must preserve the
behavior of each input, including a changed result from the mutant.
A translator that always returns the original answers fails this check.

## Method

1. Reproduce the existing managed batch unchanged, including the fresh
   suffix, negative and assembly controls. Read the DEX instructions of
   the original and the raw recompile with the SDK's dexdump. Retain the
   helper method listings for static comparison. Count no static matches
   as proof of behavior.
2. Feed the original DEX to [Ubuntu Enjarify 1:1.0.3-5](https://packages.ubuntu.com/noble/enjarify)
   and [dex2jvm at 6041373](https://github.com/kksimp/dex2jvm/tree/6041373e6403cf4f742fd3198b8328c1bcc53b9b).
   Repeat on the same mutant DEX. These tools can produce partial output.
   Require exactly the two expected class entries. Both are Apache-2.0.
   Use only public arithmetic fixtures in the disposable job. No install
   on a user device and no distribution of provider binaries.
3. Run each resulting JAR with full JVM verification. Re-encode with
   D8 35.0.0 build tools and execute on the same API 35 x86_64 ART
   emulator, driver and inputs. Verify device hashes. Measure 24 calls,
   a fresh-process suffix after three calls, and all 84 sequences of
   length 1 through 3 over -1, 0, 1, 2 with reset barriers. Include
   reversed and truncated probes against the original. Record observed
   rows and timing. Separate JVM, ART, changed behavior and missing data.
4. Require no errors on the original on either runtime for all three
   fixtures. Require the exact mutant observations and at least one
   distinguishable mismatch for each mutant. Reversed rows must differ
   and incomplete rows stay UNKNOWN. Reject incomplete classes, drifted
   inputs or unexpected output. Preserve evidence from the other provider
   on failure. No performance ranking or generalization from three
   fixtures, one compiler profile or shared driver and oracle.

This is a test of executable representation. It cannot restore original
Java source or establish the better provider on independent workloads.
