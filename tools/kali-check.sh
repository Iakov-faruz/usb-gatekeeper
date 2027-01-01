#!/bin/bash
# First run on a real Kali VM. Take a snapshot first. Run from SSH:
#   sudo tools/kali-check.sh          (extra arguments go to install.sh)
# Writes everything to kali-check.log. Remove afterwards: sudo packaging/uninstall.sh
cd "$(dirname "$0")/.." || exit 1
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
exec > >(tee kali-check.log) 2>&1
step() { echo; echo "== $1"; shift; "$@"; echo "-- exit $?"; }

step "system" grep -E '^(ID|VERSION_ID)=' /etc/os-release
step "python" python3 --version
step "install" packaging/install.sh "$@"
step "usbguard version" usbguard --version
step "services" systemctl is-active usbguard gatekeeper
id gktest >/dev/null 2>&1 || useradd -M gktest
usermod -aG gatekeeper-users gktest
step "list as a requester" runuser -u gktest -- /usr/local/bin/gatekeeper list
step "direct USBGuard access (must fail)" runuser -u gktest -- usbguard list-devices
step "aliases in zsh" zsh -ic 'whence -w gkl gkr'
step "service log" journalctl -u gatekeeper -n 30 --no-pager
userdel gktest
echo; echo "Done. Send back the file kali-check.log"
