#!/bin/bash
# After kali-check.sh: connect a USB stick to the VM, then run
#   sudo tools/kali-usb-test.sh
# Checks block -> request -> approve -> expiry. Does not read or write the stick.
cd "$(dirname "$0")/.." || exit 1
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
exec > >(tee kali-usb-test.log) 2>&1
G=/usr/local/bin/gatekeeper; PASS=0; FAIL=0
check() { if "${@:2}"; then PASS=$((PASS+1)); echo "PASS  $1"; else FAIL=$((FAIL+1)); echo "FAIL  $1"; fi; }
state() { usbguard list-devices | grep "^$ID: " | awk '{print $2}'; }
is() { [ "$(state)" = "$1" ]; }
disk() { lsblk -dno TRAN | grep -qx usb; }
nodisk() { ! disk; }

ID=$(usbguard list-devices | grep -m1 -E 'with-interface (\{ )?([0-9a-f:]+ )*08:' | cut -d: -f1)
[ -n "$ID" ] || { echo "no USB storage device found. Connect it to the VM and retry."; exit 1; }
usbguard list-devices | grep "^$ID: "

for u in gktest gkboss; do id "$u" >/dev/null 2>&1 || useradd -M "$u"; done
usermod -aG gatekeeper-users gktest; usermod -aG gatekeeper-approvers gkboss
trap 'userdel gktest; userdel gkboss' EXIT

check "stick is blocked" is block
check "no disk while blocked" nodisk
REQ=$(runuser -u gktest -- $G request "$ID" --reason "kali test" | awk '{print $2}')
check "request created" test -n "$REQ"
check "requester cannot approve" bash -c "! runuser -u gktest -- $G approve $REQ --minutes 1"
check "approver approves for 1 minute" runuser -u gkboss -- $G approve "$REQ" --minutes 1
sleep 5
check "stick is allowed" is allow
check "disk appears" disk
echo "waiting 70 seconds for expiry"; sleep 70
check "blocked after expiry" is block
check "disk is gone" nodisk
runuser -u gkboss -- $G log --last 10
echo "RESULT: $PASS passed, $FAIL failed"
