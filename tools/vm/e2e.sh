#!/bin/bash
# End to end tests against real USBGuard in the lab VM, with EMULATED devices.
# Starts from a fresh VM. usage: GK_VM_DIR=... tools/vm/e2e.sh
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd)
VM="$HERE/vm.sh"; PASS=0; FAIL=0
r()  { "$VM" ssh "$@" 2>&1; }
hmp(){ "$VM" hmp "$1" >/dev/null; }
check() { # label, remote command that must succeed
  if out=$(r "set -eo pipefail; $2"); then PASS=$((PASS+1)); echo "PASS  $1"
  else FAIL=$((FAIL+1)); echo "FAIL  $1"; echo "$out" | tail -8 | sed 's/^/      /'; fi; }
as() { echo "runuser -u $1 -- gatekeeper"; }
sdev='usbguard list-devices | grep STICK001 | cut -d: -f1'
blocked='sleep 1; usbguard list-devices | grep STICK001 | grep -q ": block "; test -z "$(ls /dev/sd? 2>/dev/null)"'
opened='sleep 3; usbguard list-devices | grep STICK001 | grep -q ": allow "; ls /dev/sd?'
approve() { # minutes
  r "D=\$($sdev); R=\$($(as alice) request \$D --reason 'e2e test' | awk '{print \$2}'); $(as bob) approve \$R --minutes $1" >/dev/null; }
wait_ready() { r 'for i in $(seq 1 60); do systemctl is-active -q gatekeeper && exit 0; sleep 2; done; exit 1' >/dev/null; }

"$VM" reset; "$VM" start || exit 1
tar -C "$REPO" --exclude=.git --exclude=__pycache__ -cf - . | "$VM" ssh 'mkdir -p /opt/gk && tar -C /opt/gk -xf -'
hmp "device_add usb-storage,id=s1,drive=d1,bus=xhci.0,port=4,serial=STICK001"; sleep 8

echo "== unit tests inside Ubuntu 24.04"
check "pytest" 'cd /opt/gk && python3 -m pytest -q -p no:cacheprovider'
echo "== install"
check "usbguard package installed" 'dpkg -i /opt/debs/*.deb && systemctl restart usbguard && sleep 3'
check "package allowed the stick and plugdev (the risk)" 'usbguard list-rules | grep STICK001 && grep -q plugdev /etc/usbguard/usbguard-daemon.conf'
r 'cp -a /etc/usbguard /root/usbguard.orig' >/dev/null
check "install.sh" '/opt/gk/packaging/install.sh --non-essential=remove'
check "users created" 'for u in alice bob carol plug; do useradd -M $u; done; usermod -aG gatekeeper-users alice; usermod -aG gatekeeper-approvers bob; usermod -aG plugdev plug'
check "stick is blocked after install" "$blocked"
check "keyboard and mouse stay allowed" 'test $(usbguard list-devices | grep ": allow " | grep -c "03:0") -eq 2'

r 'sleep 5' >/dev/null
check "reinstall over a running service" 'T=$(date "+%F %T"); /opt/gk/packaging/install.sh --non-essential=keep; sleep 5; ! journalctl -u gatekeeper --since "$T" --no-pager | grep recovery_failed'
echo "== permissions"
check "plugdev user cannot use USBGuard" '! runuser -u plug -- usbguard list-devices'
denied() { echo "out=\$($1 2>&1) && exit 1; echo \"\$out\"; echo \"\$out\" | grep -q '$2'"; }
check "user without role is refused" "$(denied "$(as carol) list" 'permission denied')"
check "root is refused" "$(denied 'gatekeeper list' 'permission denied')"
check "alice sees the stick" "$(as alice) list | grep -q 46f4"
check "alice cannot approve" "D=\$($sdev); $(as alice) request \$D --reason 'need files'; $(denied "$(as alice) approve 1 --minutes 1" 'permission denied')"
r 'usermod -aG gatekeeper-approvers alice' >/dev/null
check "self approval denied" "$(denied "$(as alice) approve 1 --minutes 1" 'your own request')"
r 'gpasswd -d alice gatekeeper-approvers' >/dev/null
check "bad duration refused" "$(denied "$(as bob) approve 1 --minutes 61" 'minutes must be')"

echo "== approve, expire, revoke"
check "bob approves for 1 minute" "$(as bob) approve 1 --minutes 1"
check "device is usable" "$opened"
check "nothing was written to the permanent rules" '! grep -q STICK001 /etc/usbguard/rules.conf'
sleep 70
check "blocked after expiry" "$blocked"
approve 30; check "approved again" "$opened"
check "revoke" "$(as bob) revoke \$($sdev)"
check "blocked after revoke" "$blocked"

echo "== failures"
approve 30; check "open before stop" "$opened"
check "systemctl stop gatekeeper" 'systemctl stop gatekeeper; sleep 8'
check "blocked after clean stop" "$blocked"
r 'systemctl start gatekeeper' >/dev/null; wait_ready
approve 30; check "open before SIGKILL" "$opened"
check "SIGKILL" 'systemctl kill -s KILL --kill-whom=main gatekeeper; sleep 30'
check "blocked after SIGKILL" "$blocked"
wait_ready
approve 30; check "open before hang" "$opened"
check "SIGSTOP (hung service)" 'systemctl kill -s STOP --kill-whom=main gatekeeper'
sleep 150
check "watchdog killed it and device is blocked" "$blocked"
check "service recovered" 'systemctl is-active gatekeeper'
for damage in 'rm -f' 'dd if=/dev/urandom bs=4096 count=8 of=' 'truncate -s 0'; do
  wait_ready; approve 30
  f=/var/lib/gatekeeper/gatekeeper.db
  case "$damage" in dd*) cmd="$damage$f";; *) cmd="$damage $f";; esac
  check "kill + database damaged ($damage)" "systemctl kill -s KILL --kill-whom=main gatekeeper; $cmd; sleep 30; systemctl is-active gatekeeper"
  check "blocked and recovered ($damage)" "$blocked"
done
wait_ready; approve 30
check "stop usbguard" 'systemctl stop usbguard; sleep 6'
check "warning is shown" "$(as alice) list | grep -q 'NOT guaranteed'"
check "new requests refused" "$(denied "$(as alice) request 1 --reason downtime" 'not available')"
check "known limit: approved device stays open" 'ls /dev/sd?'
check "usbguard back" 'systemctl start usbguard; sleep 12'
check "blocked after usbguard returns" "$blocked"
approve 30
check "restart of usbguard alone" 'systemctl restart usbguard; sleep 12; systemctl is-active gatekeeper'
check "blocked after usbguard restart" "$blocked"
r 'usbguard add-user -g plugdev --devices list' >/dev/null
check "unsafe ACL refuses requests" "D=\$($sdev); $(denied "$(as alice) request \$D --reason unsafe" 'unsafe')"
r 'usbguard remove-user -g plugdev' >/dev/null

echo "== settings"
CONF=/etc/gatekeeper/config.toml
r "mkdir -p /etc/gatekeeper" >/dev/null
wait_ready; approve 30; check "open before a bad setting" "$opened"
check "typo: restart fails" "echo 'max_minute = 30' > $CONF; ! systemctl restart gatekeeper"
check "typo: reason is in the journal" "journalctl -u gatekeeper -n 20 --no-pager | grep -q 'unknown setting: max_minute'"
check "typo: no restart loop" 'sleep 10; a=$(systemctl show usbguard -p InvocationID --value); sleep 20; test "$a" = "$(systemctl show usbguard -p InvocationID --value)"; systemctl is-failed --quiet gatekeeper'
check "typo: device is blocked" "$blocked"
check "poll_seconds above the limit is refused" "echo 'poll_seconds = 120' > $CONF; ! systemctl restart gatekeeper"
check "valid setting applies" "echo 'max_minutes = 30' > $CONF; systemctl restart gatekeeper"
check "new limit is enforced" "D=\$($sdev); R=\$($(as alice) request \$D --reason 'limit test' | awk '{print \$2}'); $(denied "$(as bob) approve \$R --minutes 45" 'minutes must be 1-30')"
r "rm $CONF; systemctl restart gatekeeper" >/dev/null; wait_ready

echo "== bypass and aliases"
check "manual allow-device is reverted" "usbguard allow-device \$($sdev); sleep 8; $blocked"
check "bypass attempt is in the log" "$(as bob) log --last 10 | grep -q 'event=manual_allow'"
check "aliases in an interactive shell" "runuser -u alice -- bash -ic 'gkl' | grep -q 46f4"
echo "== reject"
check "reject a request" "D=\$($sdev); R=\$($(as alice) request \$D --reason 'to reject' | awk '{print \$2}'); $(as bob) reject \$R"
echo "== audit"
check "log and CSV export" "cd /tmp && $(as bob) log --last 5 && $(as bob) log --export /tmp/audit.csv && head -3 /tmp/audit.csv"
check "requester cannot read the log" "$(denied "$(as alice) log" 'permission denied')"

echo "== reboot"
r 'systemctl reboot' >/dev/null; sleep 40; "$VM" stop; "$VM" start >/dev/null; wait_ready
check "service is active after reboot" 'systemctl is-active gatekeeper usbguard'
check "socket answers after reboot" "$(as alice) list"

echo "== uninstall"
check "uninstall.sh" '/opt/gk/packaging/uninstall.sh'
check "original configuration restored" 'diff -r /root/usbguard.orig /etc/usbguard'
check "aliases removed" '! test -e /etc/profile.d/gatekeeper-aliases.sh && ! grep -q gatekeeper /etc/bash.bashrc'
check "program removed" '! test -e /usr/local/bin/gatekeeper && ! test -e /usr/local/lib/gatekeeper'

r 'journalctl -u gatekeeper -b -1 --no-pager | tail -40' > /dev/null
"$VM" stop
echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
