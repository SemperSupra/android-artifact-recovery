# DEX source trial after the translator comparison

Predeclare before the new run. At 1b5d9cb the fresh Ledger suffix failed
to distinguish the mutant in run 52465232851. Large inputs saturated
both implementations. Keep the random suffix, but add one fixed fresh
sequence per case from the observed first mutation failures. Use Ledger
[1, 0], Peak [1, -1], Series [1, 1]. Require a mismatch between original
and mutant in the final row of each witness in fresh JVM and ART processes.
These are disclosed regressions, with no transfer claim.

The [DDC validation](https://github.com/ejfkdev/ddc/blob/661b72e73e9cbbf110f4e5f4472da94d0a99fb46/docs/zh-CN/validation.md)
reports a Java parse check. Does its raw Java also compile and preserve
state? Pin the [MIT release](https://github.com/ejfkdev/ddc/releases/tag/v0.1.35)
for Linux x86_64. Repeat the unchanged public baseline and translate
the original and mutated arithmetic DEX separately. No source patches.
Require the exact class set. Compare the same 24 calls, random suffix,
84 short sequences, reversed and missing input controls with the same
driver and device. Keep generated source observations and any failed
stage. Omitted classes, failed compilation and missing execution leave
behavior UNKNOWN. A wrong value remains a discrepancy. Keep raw JADX,
assembly, repair and other translation results separate.

Three standard public Ubuntu jobs, at most 15 minutes each. JSON only
for seven days. Only public arithmetic fixtures. Never install on a user
device, publish a provider binary or change a selected method.
