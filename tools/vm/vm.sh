#!/bin/bash
# usage: vm.sh start|stop|reset|hmp "<cmd>"|ssh <cmd...>
cd "${GK_VM_DIR:-$HOME/gk-vm}" || exit 1
SSH="ssh -i id_vm -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=8 root@127.0.0.1"
case "$1" in
  start)
    [ -f run.qcow2 ] || qemu-img create -q -f qcow2 -b base.img -F raw run.qcow2
    for i in 1 2 3; do [ -f stick$i.img ] || { truncate -s 8M stick$i.img; }; done
    nohup qemu-system-x86_64 -accel tcg,thread=multi -smp 2 -m 2048 -nographic -no-reboot \
      -kernel rootfs/boot/vmlinuz -initrd rootfs/boot/initrd.img \
      -append "root=/dev/vda rw console=ttyS0 panic=5" \
      -drive file=run.qcow2,if=virtio,format=qcow2 \
      -netdev user,id=n0,restrict=on,hostfwd=tcp:127.0.0.1:2222-:22 -device virtio-net-pci,netdev=n0 \
      -device qemu-xhci,id=xhci,p2=8,p3=8 -device usb-kbd,id=kbd,bus=xhci.0 -device usb-mouse,id=mouse,bus=xhci.0 \
      -drive if=none,id=d1,file=stick1.img,format=raw -drive if=none,id=d2,file=stick2.img,format=raw -drive if=none,id=d3,file=stick3.img,format=raw \
      -monitor unix:mon.sock,server,nowait -serial file:serial.log > qemu.log 2>&1 &
    echo $! > qemu.pid
    for i in $(seq 1 90); do $SSH true 2>/dev/null && { echo "up after ${i} tries"; exit 0; }; sleep 5; done
    echo "no ssh"; tail -20 serial.log; exit 1 ;;
  stop) [ -f qemu.pid ] && kill "$(cat qemu.pid)" 2>/dev/null; rm -f qemu.pid; sleep 1 ;;
  reset) "$0" stop; rm -f run.qcow2 ;;
  hmp) python3 - "$2" <<'PY'
import socket,sys,time
s=socket.socket(socket.AF_UNIX); s.connect('mon.sock'); s.settimeout(5)
def read():
    b=b''
    while not b.rstrip().endswith(b'(qemu)'):
        b+=s.recv(4096)
    return b.decode(errors='replace')
read(); s.sendall((sys.argv[1]+'\n').encode()); out=read()
print('\n'.join(out.splitlines()[1:-1]))
PY
  ;;
  ssh) shift; $SSH "$@" ;;
esac
