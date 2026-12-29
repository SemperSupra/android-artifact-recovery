# Disclosed transfer rehearsal for #38

A correct field list did not imply the correct Java hashCode in #90.
Test unedited readers on a different, public, hand-written value class
without Kotlin helpers. Freeze the reader commands before execution.
The candidate is the pinned binary with its flags and exact output
selection. Keep all source-specific edits out of this comparison.

Build one Java 8 source twice with D8 release, minimum 26. The second
build reverses the order of the first two terms of the object's hash.
Keep the constructor, three int getters, string and equality unchanged.
Use eight disclosed triples including repeats of individual values,
negative values and both signed limits. Compare a separate instance with
the same values in both directions, null, and one changed argument at a
time. Preserve the Java spelling of each method. Require the exact same
driver class bytes for both builds and both readers.

Run DDC 0.1.35 and JADX 1.5.6 separately. Pass just the single-class
DEX as the application input. Select only the agreed Value.java file.
Compile it without edits and without the original class on the classpath.
Use one previously compiled probe against each artifact. Observe the
reference and candidate on JVM and Android ART (API 35 x86_64). Compare
ordered fields, hashCode, string rendering and equality independently.
Keep the raw source hash, status and resource time. No retry or patch on
reader errors. Reject a missing reference or host/device disagreement.
A missing or malformed candidate observation means UNKNOWN. A changed
value means DIFFERENT. Preserve each outcome including failures.

Control predictions before reading any output

* The two original builds have identical fields, strings and equality
  results. Their hashCode differs when the first two inputs differ
  except when 32-bit arithmetic produces a collision.
* Comparing one build to the other must detect the changed hashes.
  Truncation, duplicate indices and mixed builds must preclude a match.
* We do not predict a reader winner. Count both builds as one source
  family. Do not equate aggregate fields with object fidelity.

Two independent standard Ubuntu jobs, each capped at 15 minutes. Only
this public fixture and small JSON records. No app installation. This
is a toolchain rehearsal. The producer sees the reference. These data,
derivatives and their labels are permanently disclosed.
