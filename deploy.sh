#!/usr/bin/env bash
set -euo pipefail

: "${USER:=$(id -un)}"

BASE_COMPOSE="docker-compose.yml"
APPARMOR_COMPOSE="docker-compose.apparmor.yml"
SERVICE="pe-lab"

echo "[*] PrivEsc Lab Deployment Script via w01f"
echo "[*] Checking AppArmor availability..."

up_and_detach() {
  docker compose "$@" up -d --build --remove-orphans
}

wait_running() {
  echo "[*] Waiting for container '$SERVICE' to be running..."
  for i in {1..30}; do
    cid="$(docker compose ps -q "$SERVICE" || true)"
    if [[ -n "${cid:-}" ]] && [[ "$(docker inspect -f '{{.State.Running}}' "$cid" 2>/dev/null || echo false)" == "true" ]]; then
      echo "[OK] $SERVICE is running."
      return 0
    fi
    sleep 0.5
  done
  echo "[WARN] $SERVICE did not report running yet—continuing anyway."
  return 0
}

enter_shell() {
  echo "[*] Entering ctf shell..."
  docker compose exec "$SERVICE" bash -l
}

if command -v aa-status >/dev/null 2>&1 && aa-status >/dev/null 2>&1; then
  echo "[OK] AppArmor detected and active."
  if [[ -f "$APPARMOR_COMPOSE" ]]; then
    echo "[*] Running with AppArmor profile loader (detached)..."
    up_and_detach -f "$BASE_COMPOSE" -f "$APPARMOR_COMPOSE"
  else
    echo "[WARN] AppArmor override file not found: $APPARMOR_COMPOSE"
    echo "[*] Running base lab only (detached)..."
    up_and_detach -f "$BASE_COMPOSE"
  fi
else
  echo "[WARN] AppArmor not available or not enabled on host."
  echo "[*] Running base lab without AppArmor (detached)..."
  up_and_detach -f "$BASE_COMPOSE"
fi

wait_running
enter_shell