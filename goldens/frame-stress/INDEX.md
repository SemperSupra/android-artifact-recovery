# Disclosed indexed halfword experiment

Keep the previous four readers frozen at public 83e6757. Test a new
candidate on both frame-stress sources, both architectures and both
build levels. Reuse the frame-aware reader for its existing cases.
No case selection by path name, build level or expected label.

Require an explicit input mask before helper invocation, evidence that
the index survives the call, the full two-byte access interval inside
local storage, matching store and load addresses, and verified frame
restoration. Reject untracked writes, conditional choices, missing
references and ambiguous overlaps. Vary mask, index, stride, base,
saved registers and restoration separately in negative controls.

Report positive coverage against 0/8 indexed and 8/8 constant-slot
positives. Require zero false attributions and preservation of the
earlier disclosures, including arithmetic, flipped and missing controls.
Do not promote this fitted reader to unseen qualification.
