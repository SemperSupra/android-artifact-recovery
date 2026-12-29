# Arm64 arithmetic controls

Disclosed experiment, no reader changes. Use selection.cpp from
c68a026. Two separate standard public jobs run for up to ten minutes
each. Keep only JSON observations for seven days. No app or user data.

* Compile the original with NDK 27.0.12077973 for Arm64 at O0 and
  observe 32 ordered pairs in QEMU user mode. Repeat with both conditions
  inverted, then with both replacements copying the stored signed
  halfword. Keep the helper and all other columns fixed. Check retained
  frames, the condition on 7, all forward targets and each helper
  reference. Remove only the reference in a text copy and require
  abstention. Never execute the edited text.
* In parallel compile the same sources for native Arm64 Linux on an
  Arm64 runner. Compare direct execution and user-mode emulation on
  exactly the same host executable. This is a separate calibration.
  The Linux and Android toolchains produce different binaries.

For n equal to 7 the original returns helper then replacement, otherwise
replacement then helper. The inversion must swap these outcomes.
The copied pair must return helper twice. Check all rows with both n
classes and demand UNKNOWN on missing data. Compare against the original
in every case. Preserve all incompatible readings. Unsupported platforms,
missing controls or incomplete cases preclude a positive conclusion.
Shared arithmetic and shared inputs limit independence. No Android Arm64
guest, general branch reader or blind qualification claim.
