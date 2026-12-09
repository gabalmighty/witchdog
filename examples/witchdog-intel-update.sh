#!/usr/bin/env bash
# Witch Dog endpoint intel updater (Linux/macOS).
# Intended caller: a systemd timer or cron job in an unprivileged account,
# about every 6 hours. It updates signed intel DATA only.
# It never updates Witch Dog code.
#
# Example cron entry (adjust paths, run with crontab -e as the scan user):
#   17 */6 * * * WITCHDOG_HOME=/opt/witchdog /opt/witchdog/examples/witchdog-intel-update.sh >>/var/log/witchdog-intel.log 2>&1
#
# Example systemd timer: use a .service with this ExecStart and a matching
# .timer with OnUnitActiveSec=6h and RandomizedDelaySec=600.
set -euo pipefail
if [ -z "${WITCHDOG_HOME:-}" ]; then
  echo "Set WITCHDOG_HOME." >&2
  exit 2
fi
INTEL_DIR="${WITCHDOG_INTEL_DIR:-$WITCHDOG_HOME/.witchdog/intel}"
python3 "$WITCHDOG_HOME/tools/intel_update.py" --out "$INTEL_DIR"
