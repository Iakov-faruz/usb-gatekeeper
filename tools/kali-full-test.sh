#!/bin/bash
# Runs the automatable parts of docs/kali-test-plan.md. Needs an installed
# Gatekeeper and one USB stick (its content is only mounted read-only).
# Take a snapshot first and run from SSH:   sudo tools/kali-full-test.sh
# Takes about 10 minutes. Not covered: reboot, unplugging, desktop, uninstall.
cd "$(dirname "$0")/.." || exit 1
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
# One run at a time. Taken before tee, so a second run cannot truncate the log.
exec 9>/run/gatekeeper-full-test.lock
flock -n 9 || { echo "another full test is already running"; exit 1; }
exec > >(tee kali-full-test.log) 2>&1
G=/usr/local/bin/gatekeeper; CONF=/etc/gatekeeper/config.toml; PASS=0; FAIL=0; SKIP=0; FAILED=(); OPENED=0; SHIFTED=0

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
    if ! { id gktest && id gkboss; } >/dev/null 2>&1; then
        echo "ABORT: a test user disappeared during the run; results would be meaningless"; exit 1
    fi
    if out=$("${@:2}" 2>&1); then PASS=$((PASS+1)); echo "PASS  $1"
    else FAIL=$((FAIL+1)); FAILED+=("$1"); echo "FAIL  $1"; echo "$out" | tail -5 | sed 's/^/      /'; fi
}
# opens: a step that must leave the stick open. closes: only meaningful if it did.
opens() { local before=$FAIL; OPENED=0; check "$@"; [ "$FAIL" -ne "$before" ] || OPENED=1; }
closes() {
    if [ "$OPENED" = 1 ]; then check "$@"
    else SKIP=$((SKIP+1)); echo "SKIP  $1 (the stick was never opened)"; fi
}
logged() { a log --last 40 | grep -q "event=$1"; }

[ -x $G ] || { echo "not installed: run sudo packaging/install.sh first"; exit 1; }
[ -n "$(id_)" ] || { echo "no USB stick found. Connect it to the VM and retry."; exit 1; }
[ ! -e $CONF ] || { echo "$CONF exists; this test would overwrite it. Move it away first."; exit 1; }
# A journal position, not a time: this test moves the clock.
cursor=$(journalctl -n 1 --show-cursor --no-pager | sed -n 's/^-- cursor: //p')
[ -n "$cursor" ] || { echo "cannot read the journal cursor"; exit 1; }
cleanup() {
    if [ "$SHIFTED" = 1 ]; then date -s '+1 day' >/dev/null; timedatectl set-ntp true 2>/dev/null; fi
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
check "no recovery_failed during reinstall" bash -c "! journalctl -u gatekeeper --after-cursor='$cursor' --no-pager | grep recovery_failed"
check "service ready" ready

echo "== normal use"
check "stick is blocked" blocked
opens "approve for 1 minute" approve 1
sleep 70
closes "blocked after expiry" blocked
opens "approve for 10 minutes" approve 10
closes "revoke" a revoke "$(id_)"
closes "blocked after revoke" blocked
R=$(request)
check "reject" a reject "$R"
check "rejected request cannot be approved" denied 'no such pending request' a approve "$R" --minutes 1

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
opens "open before stop" approve 30
systemctl stop gatekeeper; sleep 8
closes "blocked after gatekeeper stops" blocked
systemctl start gatekeeper; ready
opens "open before kill" approve 30
systemctl kill -s KILL --kill-whom=main gatekeeper; sleep 30
check "service returns after kill" systemctl is-active gatekeeper
ready
closes "blocked after kill" blocked
opens "open before hang" approve 30
systemctl kill -s STOP --kill-whom=main gatekeeper; echo "waiting 150 seconds for the watchdog"; sleep 150
closes "blocked after hang" blocked
ready
opens "open before usbguard stops" approve 30
systemctl stop usbguard; sleep 6
closes "warning is shown" bash -c "runuser -u gktest -- $G list | grep 'NOT guaranteed'"
closes "known limit: approved stick stays open" bash -c 'lsblk -dno TRAN | grep -x usb'
systemctl start usbguard; sleep 12
closes "blocked after usbguard returns" blocked
ready

echo "== clock set back one day"
opens "open before clock change" approve 1
timedatectl set-ntp false 2>/dev/null; date -s '-1 day' >/dev/null && SHIFTED=1
sleep 75
closes "still expired on time" blocked
check "clock change did not break the service" systemctl is-active gatekeeper
[ "$SHIFTED" = 0 ] || { date -s '+1 day' >/dev/null; SHIFTED=0; }
timedatectl set-ntp true 2>/dev/null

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
    # The disk shows up before udev has identified its partitions. Without this
    # wait lsblk reports no file system and the mount check is silently skipped.
    udevadm settle --timeout=20; sleep 2
    # Only partitions of USB disks: partitions have an empty TRAN, so ask per disk.
    part=$(for d in $(lsblk -dpno NAME,TRAN | awk '$2=="usb"{print $1}'); do
        lsblk -lpno NAME,FSTYPE "$d" | awk '$2 ~ /fat|ntfs|ext/ {print $1}'; done | head -n 1)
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

echo; echo "RESULT: $PASS passed, $FAIL failed, $SKIP skipped"
printf 'failed: %s\n' "${FAILED[@]}"
[ "$FAIL" -eq 0 ]
