# DDC transfer check

Freeze DDC and its raw operation at 5a22146. After the three stateful
examples, test all nine remaining disclosed fixtures. Cover all six
changed implementations as well. This is a within-suite regression
check. All these cases are known and in scope for the prior comparison.
No editing the outputs, dropping failed inputs or selecting a provider.

Run three independent standard Ubuntu jobs with a 15 minute ceiling each.
Each runs three cases on its own API 35 x86_64 emulator. Build Java 8
classes using JDK 17 and release DEX using build tools 35.0.0 at min API
26. Require the exact original and mutant DEX identities from the earlier
public runs. Run the fixed vectors plus 16 extra seeded values where the
existing oracle supports mutations. Use a constant seed of 32 ones.

For each input compare the original observations with the unmodified
DDC 0.1.35 Java recompiled for JVM and ART. Require a single class,
the same driver, ordered inputs and outputs, a discriminating reversed
control, UNKNOWN on incomplete observations and preservation of each
changed implementation's own answers. Keep a failed conversion or
compile separate from a behavioral disagreement. Keep receipts for
sibling cases. Retain only public fixture JSON for seven days.

A gain on Peak cannot compensate for a regression here. A clean run
qualifies only these disclosed observations for independent review.
