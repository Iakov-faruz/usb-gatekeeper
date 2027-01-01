# USB Gatekeeper

Temporary, approved access to USB devices on Ubuntu 24.04, on top of
[USBGuard](https://usbguard.github.io/).

A user requests access to a blocked device, **someone else** approves it for
1–60 minutes, and it is blocked again automatically. USBGuard remains the only
enforcer; Gatekeeper adds identity, approval, expiry, recovery and an audit log.

> **Status:** MVP. Verified with automated tests and in a QEMU VM with
> **emulated** USB devices. The `kali` branch was also tested in a Kali VMware
> guest with a real USB stick (see `docs/kali.md`). Not tested on bare metal.

```bash
sudo packaging/install.sh
gatekeeper list
gatekeeper request 12 --reason "copy reports"
gatekeeper approve 1 --minutes 15   # as an approver
```

## Security highlights
- Caller identity comes from the kernel (`SO_PEERCRED`, `SO_PEERGROUPS`).
- No self approval; approvals never reach the permanent USBGuard rules.
- On every start the service restarts USBGuard and verifies the result, so a
  crash, hang or lost database does not leave an approval open.
- The installer removes the `plugdev` IPC access that the Ubuntu package grants.

**Known limit:** while USBGuard itself is stopped, an already approved device
stays open. See the [threat model](docs/threat-model.md).

## Tests
```bash
python3 -m pytest           # no root, no hardware
tools/vm/build.sh           # once, as root: build the lab VM image
tools/vm/e2e.sh             # end to end against real USBGuard in the VM
```

## Documentation (Hebrew)
[Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) ·
[Security decisions](docs/security-decisions.md) · [Installation](docs/installation.md) ·
[Usage](docs/usage.md) · [Testing](docs/testing.md) · [Demo](docs/demo.md) ·
[Learning notes](docs/interview-notes.md) · [Feasibility](docs/feasibility-report.md)
