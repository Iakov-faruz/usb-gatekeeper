#!/usr/bin/python3
"""Install or remove USB Gatekeeper. Run through install.sh / uninstall.sh.

Every system file that is changed is backed up first, and a manifest records
what was written, so uninstall never overwrites a later change by the admin.
"""

import argparse
import grp
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))

from gatekeeper.safe_text import clean  # noqa: E402
from gatekeeper.device import parse_attributes  # noqa: E402

USBGUARD_DIR = Path("/etc/usbguard")
CONF = USBGUARD_DIR / "usbguard-daemon.conf"
RULES = USBGUARD_DIR / "rules.conf"
ACL_DIR = USBGUARD_DIR / "IPCAccessControl.d"
STATE = Path("/var/lib/gatekeeper-install")
MANIFEST = STATE / "manifest.json"
LIB = Path("/usr/local/lib/gatekeeper")
CLIENT = Path("/usr/local/bin/gatekeeper")
SERVICE = Path("/usr/local/sbin/gatekeeper-service")
UNIT = Path("/etc/systemd/system/gatekeeper.service")
ALIASES = Path("/etc/profile.d/gatekeeper-aliases.sh")
BASHRC = Path("/etc/bash.bashrc")  # terminals that are not login shells
ZSHRC = Path("/etc/zsh/zshrc")  # Kali's default shell
SOURCE_LINE = f"[ -r {ALIASES} ] && . {ALIASES}"
GROUPS = ("gatekeeper-users", "gatekeeper-approvers")
SETTINGS = {
    "IPCAllowedUsers": "root",
    "IPCAllowedGroups": "root",
    "ImplicitPolicyTarget": "block",
    "PresentDevicePolicy": "apply-policy",
    "InsertedDevicePolicy": "apply-policy",
}
WRAPPER = """#!/usr/bin/python3 -I
import sys
sys.path.insert(0, "/usr/local/lib/gatekeeper")
from gatekeeper.{module} import main
sys.exit(main())
"""


class Abort(Exception):
    pass


# ---- pure helpers (unit tested) --------------------------------------------

def set_options(text: str, settings: dict[str, str]) -> str:
    """Set key=value lines, keeping comments and unrelated options."""
    lines, seen = [], set()
    for line in text.splitlines():
        key = line.split("=", 1)[0].strip()
        if "=" in line and key in settings:
            if key not in seen:
                lines.append(f"{key}={settings[key]}")
                seen.add(key)
            continue
        lines.append(line)
    lines += [f"{k}={v}" for k, v in settings.items() if k not in seen]
    return "\n".join(lines) + "\n"


def interfaces(rule: str) -> list[str]:
    values = parse_attributes(rule).get("with-interface", [])
    return [v for v in values if ":" in v]


def is_essential(rule: str) -> bool:
    """Only hubs and input devices: blocking those could lock the machine."""
    found = interfaces(rule)
    return bool(found) and all(i.startswith(("03:", "09:")) for i in found)


def has_input_device(rules: list[str]) -> bool:
    return any(r.startswith("allow ") and any(i.startswith("03:") for i in interfaces(r))
               for r in rules)


def filter_rules(rules: list[str], keep) -> list[str]:
    """Drop the allow rules for non essential devices the operator rejects."""
    return [r for r in rules
            if not r.startswith("allow ") or is_essential(r) or keep(r)]


def supported(release: str) -> bool:
    """Ubuntu 24.04, or Kali (rolling, so its version number is not checked)."""
    fields = dict(line.split("=", 1) for line in release.splitlines() if "=" in line)
    system = fields.get("ID", "").strip('"')
    version = fields.get("VERSION_ID", "").strip('"')
    return system == "kali" or (system, version) == ("ubuntu", "24.04")


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else ""


# ---- system actions --------------------------------------------------------

def run(*argv: str, check: bool = True) -> subprocess.CompletedProcess:
    result = subprocess.run(argv, capture_output=True, text=True, timeout=600)
    if check and result.returncode != 0:
        raise Abort(f"{' '.join(argv)} failed: {result.stderr.strip()[:300]}")
    return result


def load_manifest() -> dict:
    if MANIFEST.exists():
        return json.loads(MANIFEST.read_text())
    return {"files": {}, "groups": [], "masked_dbus": False, "removed_acl": []}


def save_manifest(manifest: dict) -> None:
    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n")


def change_file(manifest: dict, path: Path, content: str) -> None:
    entry = manifest["files"].get(str(path))
    if entry is None:  # keep the first original across reinstalls
        backup = STATE / "backup" / path.name
        shutil.copy2(path, backup)
        entry = manifest["files"][str(path)] = {"backup": str(backup)}
    path.write_text(content)
    entry["written"] = digest(path)
    save_manifest(manifest)


def choose(mode: str):
    def keep(rule: str) -> bool:
        if mode != "ask":
            return mode == "keep"
        print(f"\n  {clean(rule)}")
        return input("  Keep this device permanently allowed? [y/N] ").lower() == "y"
    return keep


def install(args: argparse.Namespace) -> None:
    if args.non_essential == "ask" and not sys.stdin.isatty():
        raise Abort("not a terminal: pass --non-essential=keep or --non-essential=remove")
    release = Path("/etc/os-release").read_text()
    if not supported(release):
        raise Abort("only Ubuntu 24.04 and Kali are supported")
    if sys.version_info < (3, 12):
        raise Abort("Python 3.12 or newer is required")
    if shutil.which("usbguard") is None:
        print("Installing usbguard. Its package allows every device connected NOW.")
        run("apt-get", "install", "-y", "usbguard")

    rules = RULES.read_text().splitlines()
    print("Connected devices:")
    listed = run("usbguard", "list-devices", check=False).stdout
    # On Kali and Debian the package does not start usbguard, so this can be empty.
    print(clean_block(listed or "(none listed: usbguard is not running yet)"))
    print("Permanent rules:")
    print(clean_block("\n".join(rules)))
    new_rules = filter_rules(rules, choose(args.non_essential))
    if not has_input_device(new_rules) and not args.no_usb_input:
        raise Abort("no USB keyboard or mouse stays allowed. If this machine has a "
                    "non USB keyboard or other access, pass --no-usb-input")

    (STATE / "backup").mkdir(mode=0o700, parents=True, exist_ok=True)
    manifest = load_manifest()

    for name in GROUPS:
        try:
            grp.getgrnam(name)
        except KeyError:
            run("groupadd", "--system", name)
            manifest["groups"].append(name)
            save_manifest(manifest)

    change_file(manifest, RULES, "".join(f"{r}\n" for r in new_rules))
    change_file(manifest, CONF, set_options(CONF.read_text(), SETTINGS))
    if ACL_DIR.is_dir():
        for acl in ACL_DIR.iterdir():
            if acl.name not in ("root", ":root"):
                shutil.move(acl, STATE / "backup" / acl.name)
                manifest["removed_acl"].append(acl.name)
                save_manifest(manifest)
    if run("systemctl", "is-enabled", "usbguard-dbus", check=False).stdout.strip() != "masked":
        manifest["masked_dbus"] = True
        save_manifest(manifest)
    # Kali and Debian ship the bridge as a separate package that may be absent.
    run("systemctl", "mask", "usbguard-dbus.service")
    run("systemctl", "stop", "usbguard-dbus.service", check=False)

    # On reinstall the running service would react to the usbguard restart below,
    # block inside its own restart of usbguard, and stall until it times out.
    run("systemctl", "stop", "gatekeeper.service", check=False)
    shutil.rmtree(LIB, ignore_errors=True)
    shutil.copytree(REPO / "src" / "gatekeeper", LIB / "gatekeeper",
                    ignore=shutil.ignore_patterns("__pycache__", "fake.py"))
    run("chmod", "-R", "u=rwX,go=rX", str(LIB))
    for path, module in ((CLIENT, "cli"), (SERVICE, "server")):
        path.write_text(WRAPPER.format(module=module))
        path.chmod(0o755)
    shutil.copy(REPO / "packaging" / "gatekeeper.service", UNIT)
    UNIT.chmod(0o644)

    shutil.copy(REPO / "packaging" / "gatekeeper-aliases.sh", ALIASES)
    ALIASES.chmod(0o644)
    for rc in (BASHRC, ZSHRC):
        if rc.exists() and SOURCE_LINE not in rc.read_text():
            change_file(manifest, rc, rc.read_text().rstrip("\n") + f"\n{SOURCE_LINE}\n")

    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "usbguard.service")
    run("systemctl", "restart", "usbguard.service")
    run("systemctl", "enable", "gatekeeper.service")
    run("systemctl", "restart", "gatekeeper.service")

    verify()
    print(f"\nInstalled. Add people with:\n  usermod -aG {GROUPS[0]} USER\n"
          f"  usermod -aG {GROUPS[1]} APPROVER\n(they must log in again)")


def verify() -> None:
    probe = run("runuser", "-u", "nobody", "--", "usbguard", "list-devices", check=False)
    if probe.returncode == 0:
        raise Abort("an unprivileged user can still talk to USBGuard")
    for unit in ("usbguard", "gatekeeper"):
        run("systemctl", "is-active", "--quiet", f"{unit}.service")
    from gatekeeper import preconditions
    problems = preconditions.check()
    if problems:
        raise Abort("unsafe configuration: " + "; ".join(problems))


def clean_block(text: str) -> str:
    return "\n".join("  " + clean(line) for line in text.splitlines())


def uninstall(args: argparse.Namespace) -> None:
    if not MANIFEST.exists():
        raise Abort("nothing to uninstall (no manifest)")
    manifest = load_manifest()
    report: list[str] = []
    run("systemctl", "disable", "--now", "gatekeeper.service", check=False)
    for path in (UNIT, CLIENT, SERVICE, ALIASES):
        path.unlink(missing_ok=True)
    shutil.rmtree(LIB, ignore_errors=True)
    run("systemctl", "daemon-reload")

    for name, entry in manifest["files"].items():
        path = Path(name)
        if digest(path) == entry.get("written"):
            shutil.copy2(entry["backup"], path)
            report.append(f"restored {name}")
        else:
            report.append(f"NOT restored {name}: changed after installation "
                          f"(original: {entry['backup']})")
    for name in manifest["removed_acl"]:
        if (ACL_DIR / name).exists():
            report.append(f"NOT restored ACL {name}: a new file exists")
        else:
            shutil.copy2(STATE / "backup" / name, ACL_DIR / name)
            report.append(f"restored ACL {name} (it can manage USBGuard again)")
    if manifest["masked_dbus"]:
        run("systemctl", "unmask", "usbguard-dbus.service")
        report.append("unmasked usbguard-dbus")
    run("systemctl", "restart", "usbguard.service")

    if args.purge:
        for name in manifest["groups"]:
            run("groupdel", name, check=False)
        shutil.rmtree("/var/lib/gatekeeper", ignore_errors=True)
        report.append("removed groups and audit database")
    else:
        report.append("kept groups and /var/lib/gatekeeper (use --purge to remove)")
    # Keep the backups; only retire the manifest so the next install starts fresh.
    MANIFEST.rename(STATE / "manifest.uninstalled.json")
    print("\n".join(report))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    add = sub.add_parser("install")
    add.add_argument("--non-essential", choices=("ask", "keep", "remove"), default="ask",
                     help="permanent rules for devices that are not hubs or input")
    add.add_argument("--no-usb-input", action="store_true",
                     help="the machine does not depend on a USB keyboard")
    remove = sub.add_parser("uninstall")
    remove.add_argument("--purge", action="store_true")
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print("run as root", file=sys.stderr)
        return 1
    try:
        (install if args.action == "install" else uninstall)(args)
    except (Abort, OSError, subprocess.TimeoutExpired) as error:
        print(f"ABORTED: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
