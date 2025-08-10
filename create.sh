mkdir -p apparmor

cat > apparmor/loader.sh <<'SH'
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
SH
chmod +x apparmor/loader.sh

cat > apparmor/loader.Dockerfile <<'DOCKER'
FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      apparmor apparmor-utils ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY loader.sh /loader.sh
ENTRYPOINT ["/loader.sh"]
DOCKER

cat > apparmor/pe-lab-deny-flag.profile <<'AA'
#include <tunables/global>

/** pe-lab-deny-flag **/
profile pe-lab-deny-flag flags=(attach_disconnected,mediate_deleted) {
  file,
  network,
  capability,
  mount,

  deny /root/ r,
  deny /root/flag.txt r,

  / r,
  /** r,
  /proc/** r,
  /sys/** r,
  /dev/** rwm,
  /tmp/** rwk,
  /run/** rwk,
  /var/tmp/** rwk,

  /** mr,
}
AA