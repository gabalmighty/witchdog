#!/usr/bin/env bash
# Witch Dog heartbeat receipt emitter (Linux/macOS).
# Run after each scheduled scan in an unprivileged account.
# Required environment:
#   WITCHDOG_HOME      Trusted Witch Dog checkout
#   WITCHDOG_HOST_ID   Pseudonymous label for this endpoint (no hostname)
#   WITCHDOG_SCAN_JSON Private scan.json from the latest scan
#   WITCHDOG_RECEIPTS  Private folder that receives receipt JSON files
set -euo pipefail
for name in WITCHDOG_HOME WITCHDOG_HOST_ID WITCHDOG_SCAN_JSON WITCHDOG_RECEIPTS; do
  if [ -z "${!name:-}" ]; then
    echo "Set $name." >&2
    exit 2
  fi
done
mkdir -p "$WITCHDOG_RECEIPTS"
stamp="$(date +%Y%m%d-%H%M%S)"
python3 "$WITCHDOG_HOME/tools/heartbeat.py" emit \
  --host-id "$WITCHDOG_HOST_ID" --scan-json "$WITCHDOG_SCAN_JSON" \
  --output "$WITCHDOG_RECEIPTS/$WITCHDOG_HOST_ID-$stamp.json"
