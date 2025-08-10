#!/usr/bin/env bash
set -euo pipefail
PROFILE_NAME="pe-lab-deny-flag"
PROFILE_SRC="/profile"
PROFILE_DST="/etc/apparmor.d/$PROFILE_NAME"

if ! aa-status >/dev/null 2>&1; then
  echo "[ERR] AppArmor not available/enabled on host."
  exit 1
fi

echo "[INFO] Installing AppArmor profile: $PROFILE_NAME"
cp "$PROFILE_SRC" "$PROFILE_DST"

# Load/replace profile into host kernel
apparmor_parser -r -W "$PROFILE_DST"
echo "[OK] Profile loaded: $PROFILE_NAME"

aa-status | grep -q "$PROFILE_NAME" && echo "[OK] Verified profile present." || {
  echo "[ERR] Profile not reported by aa-status."; exit 1; }
