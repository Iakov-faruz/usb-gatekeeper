V="./vm.sh ssh"; H="./vm.sh hmp"
run(){ echo "\$ $*"; ./vm.sh ssh "$*" 2>&1; echo "[exit $?]"; }
plug(){ $H "drive_add 0 if=none,id=$1,file=stick${3}.img,format=raw" >/dev/null; $H "device_add usb-storage,id=$2,drive=$1,bus=xhci.0,port=$4,serial=STICK00$3"; sleep 8; }
echo "## E8 replug on same and different port"
plug e1 s1 1 4; run "usbguard list-devices | grep STICK001"; $H "device_del s1"; sleep 4
plug e2 s1 1 4; run "usbguard list-devices | grep STICK001"; $H "device_del s1"; sleep 4
plug e3 s1 1 6; run "usbguard list-devices | grep STICK001"
echo "## E9 usbguard restart: effect on permanently allowed devices"
run 'dmesg -C; findmnt /mnt; ID=$(usbguard list-devices | grep STICK001 | cut -d: -f1); usbguard allow-device -p $ID; sleep 3; D=$(ls /dev/sd? | head -1); mkfs.ext4 -q -F $D; mount $D /mnt; echo data > /mnt/f; sync; dmesg -C; systemctl restart usbguard; sleep 5; findmnt -n /mnt; cat /mnt/f; echo 3 > /proc/sys/vm/drop_caches; cat /mnt/f; dmesg | head; umount /mnt'
echo "## E10 SIGKILL usbguard"
run 'systemctl show usbguard -p Restart -p MainPID -p NotifyAccess -p Type; systemctl kill -s KILL usbguard; sleep 8; systemctl is-active usbguard; usbguard list-devices | wc -l'
