#!/bin/bash
# Build the Ubuntu 24.04 lab image used by vm.sh. Run as root on Ubuntu 24.04.
set -euo pipefail
D="${GK_VM_DIR:-$HOME/gk-vm}"; R="$D/rootfs"; mkdir -p "$D"; cd "$D"
apt-get install -y qemu-system-x86 qemu-utils debootstrap e2fsprogs openssh-client
debootstrap --variant=minbase --components=main,universe \
  --include=systemd-sysv,linux-image-virtual,udev,kmod,openssh-server,python3,python3-pytest,sudo,iproute2,usbutils,sqlite3 \
  noble "$R" http://archive.ubuntu.com/ubuntu
mount -t proc proc "$R/proc"; mount --bind /dev "$R/dev"; trap 'umount "$R/dev" "$R/proc"' EXIT
cp /etc/resolv.conf "$R/etc/resolv.conf"
K=$(ls "$R/lib/modules")
chroot "$R" apt-get update
chroot "$R" apt-get install -y --no-install-recommends "linux-modules-extra-$K" initramfs-tools zstd
chroot "$R" update-initramfs -c -k "$K"
chroot "$R" apt-get clean
chroot "$R" apt-get install -y --download-only --no-install-recommends usbguard
mkdir -p "$R/opt/debs"; cp "$R"/var/cache/apt/archives/*.deb "$R/opt/debs/"
ssh-keygen -q -t ed25519 -N '' -f id_vm
install -D -m 600 id_vm.pub "$R/root/.ssh/authorized_keys"
printf '[Match]\nName=en*\n[Network]\nDHCP=yes\n' > "$R/etc/systemd/network/20-wired.network"
chroot "$R" systemctl enable systemd-networkd ssh
echo gkvm > "$R/etc/hostname"
echo '/dev/vda / ext4 errors=remount-ro 0 1' > "$R/etc/fstab"
umount "$R/dev" "$R/proc"; trap - EXIT
truncate -s 4G base.img; mkfs.ext4 -q -F -d "$R" base.img
echo "lab image ready in $D"
