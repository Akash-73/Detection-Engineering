#!/usr/bin/env bash
# Attack Simulation: SSH Brute Force / Password Spray (T1110)
#
# Pairs with: sigma/linux/ssh_bruteforce.yml
#
# WHAT THIS DOES: makes repeated failed SSH login attempts against a target
# host, generating the "Failed password" auth log lines the rule counts.
#
# !! SAFETY & AUTHORIZATION !!
#   - Run ONLY against a lab host you own / are explicitly authorized to test.
#   - Brute-forcing systems you don't own is illegal. Do not do it.
#   - This uses deliberately wrong credentials; it will NOT gain access.
#
# Expected detection: "SSH Authentication Failures Indicating Brute Force or
# Password Spray" fires when >10 failures from one source in 5 minutes.
#
# Usage: ./sim_ssh_bruteforce.sh <target_lab_ip>

TARGET="${1:-127.0.0.1}"
ATTEMPTS=15

echo "[SIM] Simulating SSH brute force (T1110) against lab host $TARGET"
echo "[SIM] Using intentionally invalid credentials — no access will be gained."

for i in $(seq 1 $ATTEMPTS); do
    # sshpass with a bogus password; -o options prevent prompts/host-key stalls
    sshpass -p "wrong_password_$i" ssh \
        -o ConnectTimeout=3 \
        -o StrictHostKeyChecking=no \
        -o PreferredAuthentications=password \
        -o PubkeyAuthentication=no \
        "invalid_user_$i@$TARGET" exit 2>/dev/null
    echo "[SIM] attempt $i sent"
done

echo "[SIM] Done. Check the target's /var/log/auth.log and your SIEM."
