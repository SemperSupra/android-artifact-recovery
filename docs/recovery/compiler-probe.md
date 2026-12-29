# Compiler transfer on the stateful public DEX pairs

Register a compiler change against the disclosed cases of #81 before
execution. Use [Eclipse ECJ 3.38.0](https://central.sonatype.com/artifact/org.eclipse.jdt/ecj/3.38.0)
and javac separately with Java 8 source, no debug data, SDK 35 D8 release
and min API 26. The [compiler diversity study](https://arxiv.org/abs/2005.11315)
motivates the question. It supplies no Android success rate.

For Ledger, Peak and Series, compare original and memory-losing mutations.
Measure distinct input DEX bytes and normalized SDK instruction listings
per pair. A changed class or file hash alone is weak evidence of a new
instruction stream. Require source, class and payload identities and
keep the probe separate. Run both compiled originals and mutations on a
verified JVM and ART API 35 x86_64. Match the fixed two-call witnesses
and all 84 sequences per implementation against the existing oracle.

Run raw JADX 1.5.6 and DDC 0.1.35 on each distinct DEX. Check both class
files, recompile with javac and repeat on both runtimes. No source patches.
Does the Peak nonzero state update still disappear? Report exact changes,
including wrong answers and missed mutations. Different valid values are
observations. Fail on missing evidence, VM disagreement, an insensitive
fixture or a tool failure. Keep incomplete attempts UNKNOWN. Do not select
an implementation. Inputs and compiler choices are disclosed, with
shared D8, SDK, oracle and drivers. No independent qualification.

Three concurrent standard public Linux jobs, 15 minutes each at most.
JSON only for seven days, no private artifacts, no device installation.
