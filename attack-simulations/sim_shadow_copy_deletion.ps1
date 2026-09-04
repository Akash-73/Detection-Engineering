# Attack Simulation: Volume Shadow Copy Deletion (T1490)
#
# Pairs with: sigma/windows/shadow_copy_deletion.yml
#
# WHAT THIS DOES: reproduces the exact command ransomware uses to delete
# shadow copies so victims can't restore files. Running it should trigger
# the paired Sigma rule in your SIEM.
#
# !! SAFETY !!
#   - Run ONLY in an isolated lab VM you can roll back.
#   - This genuinely deletes shadow copies on the machine it runs on.
#   - Never run on production or any system with data you care about.
#   - Requires an elevated (Administrator) PowerShell.
#
# Expected detection: "Volume Shadow Copy Deletion via Vssadmin or WMIC"
# fires at level: high

Write-Host "[SIM] Simulating shadow copy deletion (T1490) - LAB ONLY" -ForegroundColor Yellow

# Technique 1: vssadmin (most common in real ransomware)
vssadmin delete shadows /all /quiet

# Technique 2: wmic variant (uncomment to also test the wmic selection)
# wmic shadowcopy delete

# Technique 3: PowerShell WMI variant (uncomment to test that selection)
# Get-WmiObject Win32_Shadowcopy | ForEach-Object { $_.Delete() }

Write-Host "[SIM] Done. Check your SIEM for the shadow-copy-deletion alert." -ForegroundColor Green
