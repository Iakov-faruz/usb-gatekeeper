#!/bin/bash
# Runs the automatable parts of docs/kali-test-plan.md. Needs an installed
# Gatekeeper and one USB stick (its content is only mounted read-only).
# Take a snapshot first and run from SSH:   sudo tools/kali-full-test.sh
# Takes about 10 minutes. Not covered: reboot, unplugging, desktop, uninstall.
cd "$(dirname "$0")/.." || exit 1
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
exec > >(tee kali-full-test.log) 2>&1
G=/usr/local/bin/gatekeeper; CONF=/etc/gatekeeper/config.toml; PASS=0; FAIL=0; FAILED=()

u() { runuser -u gktest -- $G "$@"; }
a() { runuser -u gkboss -- $G "$@"; }
stick() { usbguard list-devices 2>/dev/null | grep -m1 -E 'with-interface (\{ )?([0-9a-f:]+ )*08:'; }
id_() { stick | cut -d: -f1; }
blocked() { sleep 2; stick | grep -q '^[0-9]*: block ' && ! lsblk -dno TRAN | grep -qx usb; }
opened() { for _ in 1 2 3 4 5 6 7 8; do stick | grep -q '^[0-9]*: allow ' && lsblk -dno TRAN | grep -qx usb && return 0; sleep 1; done; return 1; }
request() { u request "$(id_)" --reason "full test" | awk '{print $2}'; }
approve() { a approve "$(request)" --minutes "$1" >/dev/null && opened; }
ready() { for _ in $(seq 1 60); do a list >/dev/null 2>&1 && ! a list | grep -q 'NOT guaranteed' && [ -n "$(id_)" ] && return 0; sleep 2; done; return 1; }
denied() { local out; out=$("${@:2}" 2>&1) && return 1; echo "$out" | grep -q "$1" || { echo "$out"; return 1; }; }
check() {
    local out
    if out=$("${@:2}" 2>&1); then PASS=$((PASS+1)); echo "PASS  $1"
    else FAIL=$((FAIL+1)); FAILED+=("$1"); echo "FAIL  $1"; echo "$out" | tail -5 | sed 's/^/      /'; fi
}
logged() { a log --last 40 | grep -q "event=$1"; }

[ -x $G ] || { echo "not installed: run sudo packaging/install.sh first"; exit 1; }
[ -n "$(id_)" ] || { echo "no USB stick found. Connect it to the VM and retry."; exit 1; }
[ ! -e $CONF ] || { echo "$CONF exists; this test would overwrite it. Move it away first."; exit 1; }
start=$(date '+%Y-%m-%d %H:%M:%S')
cleanup() {
    rm -f $CONF; umount -l /mnt/gk-test 2>/dev/null
    systemctl start usbguard; systemctl reset-failed gatekeeper 2>/dev/null; systemctl restart gatekeeper
    userdel gktest 2>/dev/null; userdel gkboss 2>/dev/null
}
trap cleanup EXIT
for x in gktest gkboss; do id $x >/dev/null 2>&1 || useradd -M $x; done
usermod -aG gatekeeper-users gktest; usermod -aG gatekeeper-approvers gkboss

echo "== install"
check "services active" systemctl is-active usbguard gatekeeper
check "reinstall finishes" timeout 300 packaging/install.sh --non-essential=keep
sleep 5
check "no recovery_failed during reinstall" bash -c "! journalctl -u gatekeeper --since '$start' --no-pager | grep recovery_failed"
check "service ready" ready

echo "== normal use"
check "stick is blocked" blocked
check "approve for 1 minute" approve 1
sleep 70
check "blocked after expiry" blocked
check "approve for 10 minutes" approve 10
check "revoke" a revoke "$(id_)"
check "blocked after revoke" blocked
R=$(request)
check "reject" a reject "$R"
check "rejected request cannot be approved" denied . a approve "$R" --minutes 1

echo "== permissions"
R=$(request)
check "requester cannot approve" denied 'permission denied' u approve "$R" --minutes 5
usermod -aG gatekeeper-approvers gktest
check "no self approval" denied 'your own request' u approve "$R" --minutes 5
gpasswd -d gktest gatekeeper-approvers >/dev/null
check "user without role is refused" denied 'permission denied' runuser -u nobody -- $G list
check "root is refused" denied 'permission denied' $G list
check "61 minutes refused" denied 'minutes must be' a approve "$R" --minutes 61
check "0 minutes refused" denied 'minutes must be' a approve "$R" --minutes 0
check "requester cannot read the log" denied 'permission denied' u log
check "direct usbguard is refused" denied . runuser -u gktest -- usbguard list-devices
a reject "$R" >/dev/null

echo "== bypass and failures"
usbguard allow-device "$(id_)"; sleep 8
check "manual allow-device is reverted" blocked
check "manual_allow is logged" logged manual_allow
check "open before stop" approve 30
systemctl stop gatekeeper; sleep 8
check "blocked after gatekeeper stops" blocked
systemctl start gatekeeper; ready
check "open before kill" approve 30
systemctl kill -s KILL --kill-whom=main gatekeeper; sleep 30
check "service returns after kill" systemctl is-active gatekeeper
ready
check "blocked after kill" blocked
check "open before hang" approve 30
systemctl kill -s STOP --kill-whom=main gatekeeper; echo "waiting 150 seconds for the watchdog"; sleep 150
check "blocked after hang" blocked
ready
check "open before usbguard stops" approve 30
systemctl stop usbguard; sleep 6
check "warning is shown" bash -c "runuser -u gktest -- $G list | grep 'NOT guaranteed'"
check "known limit: approved stick stays open" bash -c 'lsblk -dno TRAN | grep -x usb'
systemctl start usbguard; sleep 12
check "blocked after usbguard returns" blocked
ready

echo "== clock set back one day"
check "open before clock change" approve 1
timedatectl set-ntp false 2>/dev/null; date -s '-1 day' >/dev/null
sleep 75
check "still expired on time" blocked
check "clock change did not break the service" systemctl is-active gatekeeper
date -s '+1 day' >/dev/null; timedatectl set-ntp true 2>/dev/null

echo "== settings"
mkdir -p /etc/gatekeeper
echo 'max_minute = 30' > $CONF
check "typo: restart fails" bash -c '! systemctl restart gatekeeper'
check "typo: reason is logged" bash -c "journalctl -u gatekeeper -n 20 --no-pager | grep 'unknown setting'"
echo 'max_minutes = 30' > $CONF; systemctl reset-failed gatekeeper
check "valid setting applies" systemctl restart gatekeeper
ready
R=$(request)
check "new limit is enforced" denied 'minutes must be' a approve "$R" --minutes 45
a reject "$R" >/dev/null
rm -f $CONF; systemctl restart gatekeeper; ready

echo "== audit and aliases"
rm -f /tmp/gk-audit.csv
check "CSV export" a log --export /tmp/gk-audit.csv
if command -v zsh >/dev/null; then check "zsh aliases" zsh -ic 'whence -w gkl gkr'; fi

echo "== observation: mounted stick at expiry (read only)"
if approve 1; then
    part=$(lsblk -lpno NAME,TRAN,FSTYPE | awk '$NF ~ /fat|ntfs|ext/ {print $1; exit}')
    [ -n "$part" ] || part=$(for d in $(lsblk -dpno NAME,TRAN | awk '$2=="usb"{print $1}'); do lsblk -lpno NAME,FSTYPE "$d" | awk 'NF==2{print $1; exit}'; done)
    mkdir -p /mnt/gk-test
    if [ -n "$part" ] && mount -o ro "$part" /mnt/gk-test; then
        sleep 70
        echo "INFO  after expiry: $(stick | awk '{print $2}')"
        echo "INFO  mount table: $(findmnt -n /mnt/gk-test || echo 'not mounted')"
        echo "INFO  read attempt: $(timeout 10 ls /mnt/gk-test 2>&1 | head -3 | tr '\n' ' ')"
        umount -l /mnt/gk-test 2>/dev/null
    else
        echo "INFO  no mountable file system on the stick; skipped"
        a revoke "$(id_)" >/dev/null
    fi
fi

echo; echo "RESULT: $PASS passed, $FAIL failed"
printf 'failed: %s\n' "${FAILED[@]}"
[ "$FAIL" -eq 0 ]
