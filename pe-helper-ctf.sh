#!/usr/bin/env bash
# Aung Myat Thu (w01f)
# pe-helper-ctf.sh (SAFE)
# Privilege Escalation Helper for CTF / sandbox use

set -euo pipefail

color() {
  [[ "${NO_COLOR:-0}" == "1" ]] && { printf "%s" "$2"; return; }
  case "$1" in
    r) printf "\033[31m%s\033[0m" "$2";;
    g) printf "\033[32m%s\033[0m" "$2";;
    y) printf "\033[33m%s\033[0m" "$2";;
    b) printf "\033[34m%s\033[0m" "$2";;
    *) printf "%s" "$2";;
  esac
}
red(){ color r "$*"; echo; }
green(){ color g "$*"; echo; }
yellow(){ color y "$*"; echo; }
blue(){ color b "$*"; echo; }
bold(){ printf "\033[1m%s\033[0m\n" "$*"; }
info(){ printf "[INFO] %s\n" "$*"; }
warn(){ yellow "[WARN] $*"; }
err(){ red "[ERR] $*"; }
hr(){ printf '%*s\n' "${COLUMNS:-80}" '' | tr ' ' -; }
pause(){ read -r -p "Press Enter to continue..." _ || true; }
need(){ command -v "$1" >/dev/null 2>&1 || { err "Need $1"; exit 2; }; }


MARKER="/tmp/pe_helper_marker.txt"
CACHE="/tmp/.pe_helper_sudo_l.txt"
REPORT_DIR="/tmp"
NO_COLOR="${NO_COLOR:-0}"

# ---------- Vector map (binary → class, severity, GTFOBins slug) ----------
declare -A V_CLASS V_SEV V_URL
add_vect(){ V_CLASS["$1"]="$2"; V_SEV["$1"]="$3"; V_URL["$1"]="$4"; }
add_vect bash       "Shell"        "critical" "bash/#sudo"
add_vect sh         "Shell"        "critical" "sh/#sudo"
add_vect zsh        "Shell"        "critical" "zsh/#sudo"
add_vect python     "Code Exec"    "high"     "python/#sudo"
add_vect python3    "Code Exec"    "high"     "python/#sudo"
add_vect perl       "Code Exec"    "high"     "perl/#sudo"
add_vect ruby       "Code Exec"    "high"     "ruby/#sudo"
add_vect php        "Code Exec"    "high"     "php/#sudo"
add_vect node       "Code Exec"    "high"     "node/#sudo"
add_vect awk        "Exec"         "high"     "awk/#sudo"
add_vect find       "Exec"         "high"     "find/#sudo"
add_vect tar        "File Write"   "high"     "tar/#sudo"
add_vect tee        "File Write"   "medium"   "tee/#sudo"
add_vect cp         "File Write"   "medium"   "cp/#sudo"
add_vect mv         "File Write"   "medium"   "mv/#sudo"
add_vect dd         "File Write"   "medium"   "dd/#sudo"
add_vect rsync      "Exec"         "high"     "rsync/#sudo"
add_vect vi         "Editor"       "high"     "vi/#sudo"
add_vect vim        "Editor"       "high"     "vim/#sudo"
add_vect vimdiff    "Editor"       "high"     "vim/#sudo"
add_vect nano       "Editor"       "medium"   "nano/#sudo"
add_vect less       "Pager"        "high"     "less/#sudo"
add_vect more       "Pager"        "high"     "more/#sudo"
add_vect man        "Pager"        "high"     "man/#sudo"
add_vect env        "Env Control"  "high"     "env/#sudo"
add_vect ldconfig   "Library"      "medium"   "ldconfig/#sudo"
add_vect systemctl  "Services"     "high"     "systemctl/#sudo"
add_vect service    "Services"     "high"     "service/#sudo"
add_vect journalctl "Services"     "medium"   "journalctl/#sudo"
add_vect docker     "Container"    "high"     "docker/#sudo"
add_vect podman     "Container"    "high"     "podman/#sudo"
add_vect nmap       "Network"      "medium"   "nmap/#sudo"
add_vect openssl    "Crypto"       "medium"   "openssl/#sudo"
add_vect sudoedit   "Editor"       "high"     "sudoedit/#sudo"

SUDO_L_OUT=""
HAS_SETENV=0
HAS_NOEXEC=0
HAS_SECURE_PATH=0
HAS_ALL_NOPASSWD=0
declare -A RULES
declare -A FOUND_CMD FOUND_NOPASSWD_CMD

# FIX: remove stray '='
# jesc(){ python3 - <<'PY' "$1"; import json,sys; print(json.dumps(sys.argv[1])); PY ; }

collect_sudo_l() {
  need sudo; need awk; need sed; need grep
  info "Collecting 'sudo -l' for user '$USER' (locale C for stable parse)…"
  if ! SUDO_L_OUT="$(LANG=C sudo -n -l 2>&1 || true)"; then
    SUDO_L_OUT="$(LANG=C sudo -l 2>&1 || true)"
  fi
  echo "$SUDO_L_OUT" > "$CACHE"
}

parse_rules() {
  [[ -s "$CACHE" ]] && SUDO_L_OUT="$(cat "$CACHE")"
  HAS_SETENV=0; HAS_NOEXEC=0; HAS_SECURE_PATH=0; HAS_ALL_NOPASSWD=0
  RULES=(); FOUND_CMD=(); FOUND_NOPASSWD_CMD=()

  grep -Eq 'SETENV|env_keep' <<<"$SUDO_L_OUT" && HAS_SETENV=1 || true
  grep -Eq 'NOEXEC'          <<<"$SUDO_L_OUT" && HAS_NOEXEC=1 || true
  grep -Eq 'secure_path'     <<<"$SUDO_L_OUT" && HAS_SECURE_PATH=1 || true
  grep -Eq 'NOPASSWD:[[:space:]]*ALL' <<<"$SUDO_L_OUT" && HAS_ALL_NOPASSWD=1 || true

  mapfile -t lines < <(echo "$SUDO_L_OUT" | awk '
    /may run the following commands/ {inlist=1; next}
    inlist && NF {print}')

  ridx=0
  for line in "${lines[@]}"; do
    runas="$(sed -n 's/^(\([^)]*\)).*$/\1/p' <<<"$line" | tr -d " ")"
    tags="$(sed -n 's/^([^)]*)[[:space:]]*\([^:]*\):.*$/\1/p' <<<"$line" | xargs)"
    clist="$(sed -n 's/^.*: *//p' <<<"$line")"
    IFS=',' read -ra cmds <<<"$clist"
    for c in "${cmds[@]}"; do
      c="$(sed -E 's/^\s+//;s/\s+$//' <<<"$c")"; [[ -z "$c" ]] && continue
      b="$(awk '{print $1}' <<<"$c" | awk -F/ '{print $NF}')"
      idx=$((++ridx))
      RULES["$idx"]="$runas|$tags|$c|$b"
      FOUND_CMD["$b"]="$line"
      grep -qi 'NOPASSWD' <<<"$tags" && FOUND_NOPASSWD_CMD["$b"]="$line" || true
    done
  done
}

score_rule() {
  IFS='|' read -r runas tags cmd base <<<"$1"
  sev="${V_SEV[$base]:-low}"
  cls="${V_CLASS[$base]:-Other}"
  runas_disp="${runas:-root}"
  score=0
  case "$sev" in low) score=1;; medium) score=2;; high) score=3;; critical) score=4;; esac
  grep -qi 'NOPASSWD' <<<"$tags" && score=$((score+2))
  grep -qE '\*|\?|\[.*\]|\{.*\}' <<<"$cmd" && score=$((score+1))
  grep -qE '(^|[[:space:]])-' <<<"$cmd" && score=$((score+1))
  grep -qi 'NOEXEC' <<<"$tags" && score=$((score-1))
  [[ -n "$runas_disp" && "$runas_disp" != "root" ]] && score=$((score-1))
  [[ $HAS_SETENV -eq 1 ]] && score=$((score+1))

  case $score in
    [0-1]) risk="low";;
    2)     risk="medium";;
    3|4)   risk="high";;
    *)     risk="critical";;
  esac
  echo "$risk|$cls|$runas_disp|$tags|$cmd|$base|$score"
}

print_summary() {
  host="$(hostname -f 2>/dev/null || hostname)"
  hr
  bold "pe-helper-ctf.sh — risk-focused sudo audit (SAFE)"
  echo "Host: $host | User: $USER | Time: $(date -Is)"
  sudo -V 2>/dev/null | head -n1 || true
  hr

  [[ $HAS_ALL_NOPASSWD -eq 1 ]] && red "[VULN] NOPASSWD: ALL (full command set)"
  [[ $HAS_SETENV -eq 1 ]] && warn "SETENV/env_keep present (watch for env injection)"
  [[ $HAS_NOEXEC -eq 1 ]] && info "NOEXEC tag seen (may reduce shell escapes)"
  [[ $HAS_SECURE_PATH -eq 1 ]] && info "secure_path is set (PATH hijack mitigations likely)"

  echo; bold "---- Likely escalation vectors ----"
  any=0
  for i in "${!RULES[@]}"; do
    res="$(score_rule "${RULES[$i]}")"
    IFS='|' read -r risk cls runas tags cmd base score <<<"$res"
    url="${V_URL[$base]:-}"
    if [[ "$risk" == "high" || "$risk" == "critical" ]]; then
      any=1
      red "[VULN] $(printf '%s' "$base")  (risk: $risk, class: $cls, runas: ${runas:-root})"
      echo "       Rule: $cmd"
      echo "       Tags: $tags"
      [[ -n "$url" ]] && echo "       Study: https://gtfobins.github.io/gtfobins/$url"
    fi
  done
  [[ $any -eq 0 ]] && green "[OK] No high/critical vectors detected."

  echo; bold "---- Other allowed commands ----"
  any=0
  for i in "${!RULES[@]}"; do
    res="$(score_rule "${RULES[$i]}")"
    IFS='|' read -r risk cls runas tags cmd base score <<<"$res"
    if [[ "$risk" == "low" || "$risk" == "medium" ]]; then
      any=1; echo "  - $base (risk: $risk, class: $cls, runas: ${runas:-root})"
    fi
  done
  [[ $any -eq 0 ]] && echo "  (none)"
}

# ---------- Benign proof (root-context write only) ----------
try_benign_with() {
  local bin="$1"
  case "$bin" in
    tee)
      echo "[proof] $(date) via tee" | sudo tee "$MARKER" >/dev/null ;;
    cp)
      local tmp; tmp="$(mktemp)"; echo "[proof] $(date) via cp" > "$tmp"
      sudo cp "$tmp" "$MARKER"; rm -f "$tmp" ;;
    awk)
      sudo awk 'BEGIN{print "[proof] " strftime() " via awk"}' >> "$MARKER" ;;
    python|python3)
      sudo "$(command -v "$bin")" - <<'PY'
import time
with open("/tmp/pe_helper_marker.txt","a") as f:
    f.write(f"[proof] {time.ctime()} via python\n")
PY
      ;;
    perl)
      sudo perl -e 'open(F,">>","/tmp/pe_helper_marker.txt"); print F "[proof] ".localtime()." via perl\n"; close F;'
      ;;
    find)
      sudo "$(command -v find)" . -maxdepth 0 -exec sh -c 'echo "[proof] $(date) via find -exec" >> /tmp/pe_helper_marker.txt' \;
      ;;
    tar)
      local d; d="$(mktemp -d)"; echo "[proof] $(date) via tar" > "$d/p"
      tar -C "$d" -cf - p | sudo tar -C / -xf - >/dev/null 2>&1 || true
      sudo cp "$d/p" "$MARKER"; rm -rf "$d" ;;
    rsync)
      local tmp; tmp="$(mktemp)"; echo "[proof] $(date) via rsync" > "$tmp"
      sudo rsync "$tmp" "$MARKER" >/dev/null 2>&1 || true
      rm -f "$tmp" ;;
    dd)
      printf "[proof] %s via dd\n" "$(date)" | sudo dd of="$MARKER" status=none ;;
    *)
      return 1 ;;
  esac
  return 0
}

benign_proof() {
  [[ -s "$CACHE" ]] || { err "Run a scan first."; return 1; }
  info "Attempting benign proof using NOPASSWD vectors (root-owned marker write)…"
  rm -f "$MARKER" || true
  local attempted=0
  for b in "${!FOUND_NOPASSWD_CMD[@]}"; do
    if try_benign_with "$b"; then attempted=1; break; fi
  done
  if [[ $attempted -eq 1 && -f "$MARKER" ]]; then
    red "[VULN] Benign proof succeeded — root-context write at: $MARKER"
    tail -n3 "$MARKER" || true
  else
    yellow "[INFO] No suitable NOPASSWD vector for benign write (or blocked)."
  fi
}

study_hints() {
  bold "==== Study Hints (read only; craft your own lab steps) ===="
  local shown=0
  declare -A printed
  for i in "${!RULES[@]}"; do
    IFS='|' read -r runas tags cmd base <<<"${RULES[$i]}"
    url="${V_URL[$base]:-}"; [[ -z "$url" ]] && continue
    [[ -n "${printed[$base]:-}" ]] && continue
    printed["$base"]=1; shown=1
    printf "  - %s: https://gtfobins.github.io/gtfobins/%s\n" "$base" "$url"
  done
  [[ $shown -eq 0 ]] && echo "  (No mapped GTFOBins pages for listed commands.)"
  echo
  echo "Tips:"
  echo "  • Prioritize NOPASSWD entries."
  echo "  • With editors/pagers: look for command-mode or file-write primitives."
  echo "  • With code runners: target root-context file write in lab VMs."
  echo "  • With SETENV: investigate LD_PRELOAD/LD_LIBRARY_PATH/PATH behavior."
}

generate_report() {
  local f="$REPORT_DIR/pe_helper_report_$(date +%Y%m%d%H%M%S).txt"
  {
    echo "Privilege Escalation Helper Report (SAFE)"
    echo "Host: $(hostname -f 2>/dev/null || hostname)"
    echo "User: $USER"
    echo "Time: $(date)"
    echo
    echo "== Raw sudo -l =="
    echo "$SUDO_L_OUT"
    echo
    echo "== Flags =="
    [[ $HAS_ALL_NOPASSWD -eq 1 ]] && echo "[VULN] NOPASSWD: ALL"
    [[ $HAS_SETENV -eq 1 ]]       && echo "[WARN] SETENV/env_keep present"
    [[ $HAS_NOEXEC -eq 1 ]]       && echo "[INFO] NOEXEC present"
    [[ $HAS_SECURE_PATH -eq 1 ]]  && echo "[INFO] secure_path present"
    echo
    echo "== High/Critical rules =="
    for i in "${!RULES[@]}"; do
      res="$(score_rule "${RULES[$i]}")"
      IFS='|' read -r risk cls runas tags cmd base score <<<"$res"
      [[ "$risk" =~ ^(high|critical)$ ]] || continue
      echo "[VULN] $base | risk=$risk | class=$cls | runas=${runas:-root} | tags=$tags | rule=$cmd"
    done
    echo
    echo "== GTFOBins references =="
    declare -A printed
    for i in "${!RULES[@]}"; do
      IFS='|' read -r _ _ _ _ base <<<"${RULES[$i]}"
      [[ -n "${V_URL[$base]:-}" && -z "${printed[$base]:-}" ]] && {
        printed["$base"]=1; echo "$base : https://gtfobins.github.io/gtfobins/${V_URL[$base]}"; }
    done
  } > "$f"
  green "Report written: $f"
}

emit_json() {
  local first=1
  printf '['
  for i in "${!RULES[@]}"; do
    IFS='|' read -r runas tags cmd base <<<"${RULES[$i]}"
    res="$(score_rule "${RULES[$i]}")"
    IFS='|' read -r risk cls runas2 tags2 cmd2 base2 score <<<"$res"
    [[ $first -eq 0 ]] && printf ','
    printf '{"base":%s,"cmd":%s,"runas":%s,"tags":%s,"class":%s,"risk":%s,"score":%s}' \
      "$(jesc "$base")" "$(jesc "$cmd")" "$(jesc "${runas2:-root}")" \
      "$(jesc "$tags2")" "$(jesc "$cls")" "$(jesc "$risk")" "$(jesc "$score")"
    first=0
  done
  printf ']\n'
}

# ---------- SAFE Shell Demo ----------
safe_shell_demo_unshare() {
  if ! command -v unshare >/dev/null 2>&1; then
    return 1
  fi
  echo "[SAFE DEMO] Launching a user-namespace shell (uid 0 emulated, no real root caps)…"
  echo "            Type 'exit' to return."
  unshare --user --map-root-user --mount-proc bash -lc '
    export PS1="(EMULATED-ROOT-NS) \u@\h:\w# "
    echo "[demo] This is NOT real root. Capabilities are not granted."
    id -a
    command -v capsh >/dev/null && capsh --print 2>/dev/null || true
    exec bash
  '
}

safe_shell_demo_fakeroot() {
  if ! command -v fakeroot >/dev/null 2>&1; then
    return 1
  fi
  echo "[SAFE DEMO] Launching a fakeroot shell (filesystem ops pretend to be root)…"
  echo "            Type 'exit' to return."
  fakeroot bash --noprofile --norc -lc '
    export PS1="(FAKEROOT) \u@\h:\w# "
    echo "[demo] This is NOT real root. Capabilities are not granted."
    id -a
    exec bash
  '
}

safe_shell_demo() {
  safe_shell_demo_unshare && return 0
  safe_shell_demo_fakeroot && return 0
  echo "[INFO] Neither unshare nor fakeroot available."
  echo "      Install one of: util-linux (unshare) or fakeroot."
  return 1
}

menu() {
  cat <<'EOF'
==== Privilege Escalation Helper (SAFE) by w01f ====
1) Scan (sudo -l)
2) Benign Proof (root-owned marker write)
3) Study Hints (GTFOBins links, no commands)
4) Generate Text Report
5) Show Raw `sudo -l`
6) Export JSON
7) SAFE Shell Demo (user namespace / fakeroot)
8) Exit
EOF
  printf "Select: "
}

main() {
  while true; do
    menu
    read -r choice || exit 0
    case "$choice" in
      1) collect_sudo_l; parse_rules; print_summary; pause ;;
      2) benign_proof; pause ;;
      3) study_hints; pause ;;
      4) generate_report; pause ;;
      5) echo "---- sudo -l (cached) ----"; [[ -z "${SUDO_L_OUT:-}" ]] && SUDO_L_OUT="$(cat "$CACHE" 2>/dev/null || true)"; printf "%s\n" "${SUDO_L_OUT:-<empty>}"; pause ;;
      6) emit_json ;;
      7) safe_shell_demo; pause ;;
      8|q|Q) exit 0 ;;
      *) echo "Invalid." ;;
    esac
  done
}

main