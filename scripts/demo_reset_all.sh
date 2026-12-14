#!/usr/bin/env bash
# Reset DNSGuard to a clean slate for the demo video (docs/DEMO_VIDEO_PROMPT.md).
# Simulation only: clears the SOC's attack/test data, and tells you how to wipe the
# website's accounts so the demo registers fresh. Does NOT touch real data.
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
cd "$HERE"

echo "== DNSGuard demo reset =="

# 1. SOC side: logs, alerts, events, confirmed impacts (keeps logins/settings).
if [ -x scripts/reset_soc_data.py ] || [ -f scripts/reset_soc_data.py ]; then
  PY="$(command -v python3)"
  [ -x /home/Panha/dns-venv/bin/python3 ] && PY=/home/Panha/dns-venv/bin/python3
  "$PY" scripts/reset_soc_data.py --yes
else
  echo "  scripts/reset_soc_data.py not found — skipping SOC reset"
fi

# 2. Reload the SOC so the console shows empty.
if [ -f scripts/soc.sh ]; then
  echo "  restarting the SOC detector ..."
  bash scripts/soc.sh restart detector >/dev/null 2>&1 && echo "  SOC reloaded" || \
    echo "  (could not restart the SOC; do it yourself: bash scripts/soc.sh restart detector)"
fi

# 3. Website side: wiping accounts needs the emulator terminal, so print the steps.
cat <<'EOF'

== Website reset (do this in the Firebase emulator terminal, Terminal 1) ==
  Press Ctrl+C to stop the emulators, then:
    cd "DNSGuard Website"
    rm -rf .emulator-data
    npm run emulators
  This clears all accounts/subscriptions so the demo registers a fresh customer.

Next: follow docs/DEMO_VIDEO_PROMPT.md from SCENE 1.
EOF
