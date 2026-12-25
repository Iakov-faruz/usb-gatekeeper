#!/bin/bash
# Short VM run for the features of the advanced branch only (the .deb, doctor,
# log chain, class policy). usage: GK_VM_DIR=... tools/vm/e2e-advanced.sh
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd)
VM="$HERE/vm.sh"; PASS=0; FAIL=0
r()  { "$VM" ssh "$@" 2>&1; }
check() {
  if out=$(r "set -eo pipefail; $2"); then PASS=$((PASS+1)); echo "PASS  $1"
  else FAIL=$((FAIL+1)); echo "FAIL  $1"; echo "$out" | tail -8 | sed 's/^/      /'; fi; }
as() { echo "runuser -u $1 -- gatekeeper"; }
sdev='usbguard list-devices | grep STICK001 | cut -d: -f1'
denied() { echo "out=\$($1 2>&1) && exit 1; echo \"\$out\"; echo \"\$out\" | grep -q '$2'"; }
ready='for i in $(seq 1 60); do systemctl is-active -q gatekeeper && exit 0; sleep 2; done; exit 1'
db=/var/lib/gatekeeper/gatekeeper.db

"$REPO/packaging/build_deb.sh" >/dev/null || exit 1
"$VM" reset; "$VM" start || exit 1
tar -C "$REPO/dist" -cf - . | "$VM" ssh 'mkdir -p /opt/dist && tar -C /opt/dist -xf -'
"$VM" hmp "device_add usb-storage,id=s1,drive=d1,bus=xhci.0,port=4,serial=STICK001" >/dev/null; sleep 8

check "install .deb" 'dpkg -i /opt/debs/*.deb && dpkg -i /opt/dist/*.deb && systemctl restart usbguard && sleep 3'
r 'cp -a /etc/usbguard /root/usbguard.orig; for u in alice bob; do useradd -M $u; done' >/dev/null
check "usb-gatekeeper-setup" 'usb-gatekeeper-setup --non-essential=remove'
r 'usermod -aG gatekeeper-users alice; usermod -aG gatekeeper-approvers bob' >/dev/null
check "doctor is clean" "$(as bob) doctor"
check "doctor is for approvers only" "$(denied "$(as alice) doctor" 'permission denied')"
r 'mkdir -p /etc/gatekeeper; echo "allowed_classes = [\"ff\"]" > /etc/gatekeeper/config.toml; systemctl restart gatekeeper' >/dev/null
r "$ready" >/dev/null
check "policy refuses a storage device" "$(denied "$(as alice) request \$($sdev) --reason 'policy test'" 'policy does not allow')"
r 'rm /etc/gatekeeper/config.toml; systemctl restart gatekeeper' >/dev/null; r "$ready" >/dev/null
check "request and approve" "R=\$($(as alice) request \$($sdev) --reason 'policy test' | awk '{print \$2}'); $(as bob) approve \$R --minutes 1; ls /dev/sd? || { sleep 3; ls /dev/sd?; }"
check "log chain is intact" "$(as bob) verify-log | grep -q 'log intact'"
check "journal carries the chain" 'journalctl -u gatekeeper --no-pager | grep "chain=[0-9a-f]\{16\}" >/dev/null'
check "edit the database" "python3 -c \"import sqlite3; c=sqlite3.connect('$db'); c.execute('UPDATE audit_events SET uid=0 WHERE id=2'); c.commit()\""
check "edit is detected" "$(denied "$(as bob) verify-log" 'LOG WAS CHANGED at id 2')"
check "doctor reports it" "$(denied "$(as bob) doctor" 'broken at id 2')"
check "removing the package uninstalls" 'dpkg -r usb-gatekeeper'
check "original configuration restored" 'diff -r /root/usbguard.orig /etc/usbguard'
check "nothing left behind" '! test -e /usr/local/bin/gatekeeper && ! test -e /usr/share/usb-gatekeeper && ! systemctl is-active -q gatekeeper'
"$VM" stop
echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
