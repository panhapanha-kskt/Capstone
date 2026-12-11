#!/usr/bin/env bash
# Start the Firebase emulators and save their data to ./.emulator-data
# every AUTOSAVE_SECONDS (default 30), not only on a clean Ctrl+C.
# Closing the terminal, `wsl --shutdown` or a crash used to lose every
# account created since the last clean exit.
set -u
cd "$(dirname "$0")/.."

PROJECT=dnsguard-9e0e1
DATA=./.emulator-data
INTERVAL="${AUTOSAVE_SECONDS:-30}"

IMPORT_ARGS=()
[ -f "$DATA/firebase-export-metadata.json" ] && IMPORT_ARGS=(--import "$DATA")

FUNCTIONS_DISCOVERY_TIMEOUT=120 npx firebase-tools emulators:start \
  --project "$PROJECT" --only auth,firestore,functions \
  "${IMPORT_ARGS[@]}" --export-on-exit "$DATA" &
EMU_PID=$!

save() {
  # Export to a temp folder first, then swap, so a kill mid-export
  # never leaves a half-written .emulator-data behind.
  local tmp="$DATA.saving"
  rm -rf "$tmp"
  if npx --no-install firebase-tools emulators:export "$tmp" --project "$PROJECT" --force >/dev/null 2>&1 \
     && [ -f "$tmp/firebase-export-metadata.json" ]; then
    rm -rf "$DATA.old"
    [ -d "$DATA" ] && mv "$DATA" "$DATA.old"
    mv "$tmp" "$DATA" && rm -rf "$DATA.old"
    # Firebase leaves firebase-export-<id> temp folders behind when a save is cut short.
    # They hold account data, so delete any older than 10 minutes (never one in progress).
    find . -maxdepth 1 -type d -name 'firebase-export-*' -mmin +10 -exec rm -rf {} + 2>/dev/null
  else
    rm -rf "$tmp"
  fi
}

autosave() {
  # Wait until the emulator hub answers before the first save.
  until curl -sf http://127.0.0.1:4400/emulators >/dev/null 2>&1; do
    kill -0 "$EMU_PID" 2>/dev/null || return
    sleep 2
  done
  while kill -0 "$EMU_PID" 2>/dev/null; do
    sleep "$INTERVAL"
    kill -0 "$EMU_PID" 2>/dev/null && save
  done
}

autosave &
SAVER_PID=$!

trap 'kill -INT "$EMU_PID" 2>/dev/null' INT TERM
wait "$EMU_PID"
wait "$EMU_PID" 2>/dev/null
kill "$SAVER_PID" 2>/dev/null
