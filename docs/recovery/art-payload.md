# Android runtime check for the JNI golden

The **Compare reassembled DEX on Android ART** workflow builds the public
JNI sample, decodes its managed code to Smali with Apktool 2.12.1 and
assembles a second APK. It checks both embedded ELF digests and runs the
two managed representations against the original x86-64 library. The probe
invokes the Kotlin analyze method in separate app_process launches on a
disposable API 35 emulator. A separate class loader selects each APK.

## Read the result

Open the workflow summary and download the art-payload artifact within
seven days. The two ordinary executions must each return six fields for
each of six vectors. The fields are fingerprint, length, zero count,
printable count, longest run and distinct byte count.

| Execution | Expected | Reason |
|---|---|---|
| Original | MATCH | All rows agree with the host reference. |
| Reassembled | MATCH | The same vector suite survives the Smali round trip. |
| Crossed | DIFFERENT | Swapping two inputs changes exactly the two expected rows. |
| Missing | UNKNOWN | Omitting the last vector leaves five correct rows. |

A nonzero process exit fails the trial even for the missing control.
Malformed output, unexpected rows and input digest mismatches block acceptance.
Review receipt.json for the emulator fingerprint, member digests, inputs,
raw observations and individual verdicts. If a job ends before the receipt
exists, inspect its first failed step. Never substitute an earlier trial.

## Replay without a device

Use the checkout SHA from the Actions checkout log. On a pull request this
is normally the test merge commit. Supply the unpacked artifact directory
and that independently obtained SHA.

    python3 -I -B tools/replay_art_payload.py ./art-payload --revision "$CHECKOUT_SHA"

This standard-library check reads the trial files without executing them.
It checks both APKs, the pushed library, driver and vectors, and independently
calculates each expected row. A zero exit prints a JSON result. Archive
the run URL, checkout revision, artifact digest and original trial before
retention expires if downstream decisions depend on the result.

The runner uses no account, connected device or private input. This
experiment covers the selected DEX and original JNI implementation on
one emulator profile. It does not install an application, reconstruct native
code, execute ARM instructions or establish equivalence beyond these inputs.
An identical DEX digest indicates a byte-preserving round trip. A changed
digest alone says nothing about a behavioral change.
