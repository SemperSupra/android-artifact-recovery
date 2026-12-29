# Localized Android resource comparison

Can a compiled Android resource table be recovered without losing the
association between locale, name and Unicode value? Test a source-owned,
resource-only APK in two physical layouts using SDK 35 AAPT2. Use default
linking and the --enable-sparse-encoding option on the same inputs with
min API 26. Count distinct resource tables by bytes. Inspect encoded type
flags before claiming that a sparse table was tested.

Use a default and twelve explicit locale directories including Arabic,
Hindi, Japanese, Chinese regions, Brazilian Portuguese and Serbian Latin.
Give every locale a unique phrase and a shared value. Add 64 default-only
strings. Omission of an override stays absent. Never count Android fallback
as recovered text. Compare all explicit rows as exact Unicode, including
the default-only keys, with separate readings by Apktool 2.12.1 and
[APKEditor 1.4.9](https://github.com/REAndroid/APKEditor/tree/57d10e494cda9707fa6883aa84a62f833317c238)
using ARSCLib. Record AAPT2's view for diagnosis. It shares the producer.

Build one additional APK per layout exchanging the two Chinese regional
phrases. It should have the same bag of strings. The comparator must
report exactly those two differences against the unchanged source and
none against the altered source. Test omissions, duplicates and incorrect
locale associations. No silent normalization of text. Preserve tool,
build, package and table identities, discrepancies and unknowns. Failure
to parse leaves a reading UNKNOWN. No runtime locale selection claim.

Two standard disposable Linux jobs, ten minutes each. No accounts,
installation, private bytes, arbitrary APKs or published binaries. Keep
small JSON observations for seven days. No provider change.
