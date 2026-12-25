# shellcheck shell=bash
# Short commands for USB Gatekeeper. Convenience only: they add no permission
# and block nothing.
alias gk='gatekeeper'
alias gkl='gatekeeper list'
alias gklog='gatekeeper log'
alias gkn='gatekeeper watch'
alias gkstatus='systemctl status gatekeeper usbguard --no-pager'
alias gkwatch='sudo journalctl -u gatekeeper -f'
# gkr DEVICE_ID "reason"
gkr() { gatekeeper request "${1:?usage: gkr DEVICE_ID REASON}" --reason "${2:?usage: gkr DEVICE_ID REASON}"; }
# gka REQUEST_ID MINUTES
gka() { gatekeeper approve "${1:?usage: gka REQUEST_ID MINUTES}" --minutes "${2:?usage: gka REQUEST_ID MINUTES}"; }
# gkv DEVICE_ID
gkv() { gatekeeper revoke "${1:?usage: gkv DEVICE_ID}"; }
alias gkd='gatekeeper doctor'
