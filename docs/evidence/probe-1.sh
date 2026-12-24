V="./vm.sh ssh"; H="./vm.sh hmp"
run(){ echo "\$ $*"; ./vm.sh ssh "$*" 2>&1; echo "[exit $?]"; }
st='for d in /sys/bus/usb/devices/[0-9]-[0-9]*; do [ -e $d/idVendor ] && echo "$(basename $d) authorized=$(cat $d/authorized) $(cat $d/product)"; done; ls /dev/sd* 2>/dev/null'
echo "## E1 default state after package install: plugdev user can manage"
run 'systemctl mask --now usbguard-dbus; systemctl start usbguard; sleep 3; systemctl is-active usbguard'
run 'su plug -c "usbguard list-devices"'
run 'su plug -c "usbguard append-rule -t \"block id ffff:ffff\""'
echo "## E2 after lock-down"
run 'usbguard remove-user -g plugdev; sed -i "s/^IPCAllowedGroups=.*/IPCAllowedGroups=root/" /etc/usbguard/usbguard-daemon.conf; systemctl restart usbguard; sleep 3; ls -A /etc/usbguard/IPCAccessControl.d; su plug -c "usbguard list-devices"'
echo "## E3 hotplug unknown storage"
$H "device_add usb-storage,id=s1,drive=d1,bus=xhci.0,port=4,serial=STICK001"; sleep 8
run "usbguard list-devices"; run "$st"
ID=$($V "usbguard list-devices" | grep STICK001 | cut -d: -f1)
echo "## E4 temporary allow"
run "usbguard allow-device $ID; sleep 3; usbguard list-devices | grep STICK; $st; grep -c STICK001 /etc/usbguard/rules.conf"
echo "## E5 block-device"
run "usbguard block-device $ID; sleep 2; usbguard list-devices | grep STICK; $st"
echo "## E6 restart drops temporary allow?"
run "usbguard allow-device $ID; sleep 2; systemctl restart usbguard; sleep 5; usbguard list-devices; $st"
echo "## E7 stop keeps device open?"
ID=$($V "usbguard list-devices" | grep STICK001 | cut -d: -f1)
run "usbguard allow-device $ID; sleep 2; systemctl stop usbguard; sleep 3; $st; cat /sys/bus/usb/devices/usb*/authorized_default"
$H "device_add usb-storage,id=s2,drive=d2,bus=xhci.0,port=5,serial=STICK002"; sleep 8
echo "## E7b new device while usbguard stopped"; run "$st"
run "usbguard list-devices"
run "usbguard allow-device 5"
run "systemctl start usbguard; sleep 5; usbguard list-devices; $st"
echo "## E8 replug: id and hash"
$H "device_del s1"; sleep 4; $H "device_add usb-storage,id=s1,drive=d1,bus=xhci.0,port=6,serial=STICK001"; sleep 8
run "usbguard list-devices | grep STICK001; $st"
run "usbguard allow-device 9999"
run "usbguard block-device abc"
$H "device_del s1"; $H "device_del s2"; sleep 3
