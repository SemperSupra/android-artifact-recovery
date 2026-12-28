#!/usr/bin/env bash
set -euo pipefail
"$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" "ndk;27.0.12077973"
zip="$RUNNER_TEMP/ghidra.zip"
curl -fsSL --retry 3 --max-time 420 https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.4_build/ghidra_12.1.4_PUBLIC_20260921.zip -o "$zip"
echo "ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db  $zip" | sha256sum -c -
unzip -q "$zip" -d "$RUNNER_TEMP"
export HEADLESS="$RUNNER_TEMP/ghidra_12.1.4_PUBLIC/support/analyzeHeadless"
python3 -I -B tools/offset/trial.py project "$1"
