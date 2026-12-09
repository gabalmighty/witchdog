# Witch Dog endpoint intel updater (Windows).
# Intended caller: Task Scheduler in an unprivileged account, about every 6 hours.
# It updates signed intel DATA only. It never updates Witch Dog code.
# Required environment:
#   WITCHDOG_HOME  Trusted Witch Dog checkout (pinned code version)
#   WITCHDOG_INTEL_DIR  Local bundle folder (default: <home>\.witchdog\intel)
$ErrorActionPreference = "Stop"
if (-not $env:WITCHDOG_HOME) { throw "Set WITCHDOG_HOME." }
$intelDir = if ($env:WITCHDOG_INTEL_DIR) { $env:WITCHDOG_INTEL_DIR } else { Join-Path $env:WITCHDOG_HOME ".witchdog\intel" }
python (Join-Path $env:WITCHDOG_HOME "tools\intel_update.py") --out $intelDir
if ($LASTEXITCODE -ne 0) { throw "Intel update HOLD; previous bundle preserved." }
Write-Host "Intel bundle verified in $intelDir"
