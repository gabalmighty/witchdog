# Witch Dog heartbeat receipt emitter (Windows).
# Run after each scheduled scan in an unprivileged account.
# Required environment:
#   WITCHDOG_HOME    Trusted Witch Dog checkout
#   WITCHDOG_HOST_ID Pseudonymous label for this endpoint (no hostname)
#   WITCHDOG_SCAN_JSON  Private scan.json from the latest scan
#   WITCHDOG_RECEIPTS   Private folder that receives receipt JSON files
$ErrorActionPreference = "Stop"
foreach ($name in @("WITCHDOG_HOME", "WITCHDOG_HOST_ID", "WITCHDOG_SCAN_JSON", "WITCHDOG_RECEIPTS")) {
  if (-not (Get-Item "Env:$name" -ErrorAction SilentlyContinue)) { throw "Set $name." }
}
New-Item -ItemType Directory -Force -Path $env:WITCHDOG_RECEIPTS | Out-Null
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$out = Join-Path $env:WITCHDOG_RECEIPTS "$env:WITCHDOG_HOST_ID-$stamp.json"
python (Join-Path $env:WITCHDOG_HOME "tools\heartbeat.py") emit `
  --host-id $env:WITCHDOG_HOST_ID --scan-json $env:WITCHDOG_SCAN_JSON --output $out
if ($LASTEXITCODE -ne 0) { throw "Heartbeat emit HOLD." }
