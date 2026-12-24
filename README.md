# USB Gatekeeper

Temporary, approved and audited access to USB devices on Linux.

> **Status: step 1 of 8.** Only the project skeleton exists. It does not block
> or approve any device yet.

## The problem

Blocking every USB device gets in the way of work. Allowing every device puts
the machine at risk. Exceptions need a second person, a time limit and a record.

## The idea

[USBGuard](https://usbguard.github.io/) enforces the block. USB Gatekeeper adds
the workflow on top of it:

1. An unknown device is blocked.
2. A user requests access and states why.
3. A different, authorized user approves it for a limited time.
4. Access ends when the time is up, and every action is logged.

## Plan

| Step | Content | Status |
| --- | --- | --- |
| 1 | Project skeleton and README | Done |
| 2 | USBGuard adapter (real and fake), `list` | Not started |
| 3 | SQLite, request and approval | Not started |
| 4 | Root service, Unix socket, no self-approval | Not started |
| 5 | Expiry and recovery after crash or reboot | Not started |
| 6 | Audit log and `log` | Not started |
| 7 | `install.sh` and `uninstall.sh` | Not started |
| 8 | Documentation and demo | Not started |

## Development

Requires Python 3.12 or newer. No runtime dependencies.

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
pytest
```
