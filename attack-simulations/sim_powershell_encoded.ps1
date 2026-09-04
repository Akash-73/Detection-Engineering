# Attack Simulation: PowerShell Encoded Command Execution (T1059.001)
#
# Pairs with: sigma/windows/powershell_encoded_command.yml
#
# WHAT THIS DOES: encodes a benign command (Write-Host) in base64 and runs
# it via -EncodedCommand, mimicking the obfuscation attackers use to hide
# their real payload. The COMMAND is harmless; the TECHNIQUE is what the
# rule detects.
#
# !! SAFETY !!
#   - Safe to run: the encoded payload only prints text.
#   - Still, run in a lab so the telemetry is clean and expected.
#
# Expected detection: "Suspicious PowerShell Encoded Command Execution"
# fires at level: medium

Write-Host "[SIM] Simulating encoded PowerShell execution (T1059.001) - LAB" -ForegroundColor Yellow

# Benign payload: just prints a message. We encode it the way an attacker
# would encode a malicious one.
$payload = 'Write-Host "This is a benign simulated payload"'
$bytes   = [System.Text.Encoding]::Unicode.GetBytes($payload)
$encoded = [Convert]::ToBase64String($bytes)

# Run it via the -EncodedCommand technique the rule looks for
powershell.exe -EncodedCommand $encoded

Write-Host "[SIM] Done. Check your SIEM for the encoded-command alert." -ForegroundColor Green
