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

## Software Arm64 guest experiment

Two separate jobs request stock default Arm64 images for API 26 and 27
on disposable x86-64 hosts. CPU acceleration is off. Each job requires a
completed boot, the selected API, arm64-v8a, an emulator property and an
explicit 64-bit ART process. Both APK variants use the original Arm64
JNI library. Failure before observation leaves behavior unknown.

After checking the GitHub archive digest, use the expected API from the
job and its checkout SHA. For the API 26 trial, for example,

    python3 -I -B tools/replay_art_payload.py ./arm-art-26 --revision "$CHECKOUT_SHA" --arm-api 26

Use --arm-api 27 for the other job. Omitting the flag requires the
existing API 35 x86-64 profile. Results apply only to the observed image,
fixture and inputs. These trials cannot establish physical device behavior.

A successful support probe can also record a negative capability result.
Emulator 37.3.10.0 found both requested system images and explicitly
rejected the Arm64 CPU before boot. Only that diagnostic together with
the selected image path and a nonzero emulator exit produces
`unsupported.txt`. This outcome means ART is UNKNOWN. Never treat job
success as an ART match. Require a validated receipt and replay for that
claim. Other launch errors and boot timeouts fail the job.
