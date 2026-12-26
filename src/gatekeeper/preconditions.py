# בדיקה ש-USBGuard מוגדר כך שרק root יכול לשנות אותו,
# ושהפעלה מחדש באמת סוגרת אישורים זמניים. אם לא - לא מאשרים כלום.

"""Is USBGuard configured so that only root can change it, and so that a
restart really closes temporary approvals? If not, we refuse to approve."""

import subprocess
from pathlib import Path

from gatekeeper.usbguard.base import UsbGuardError

# הגדרות חובה: ברירת מחדל חסימה, והחלת הכללים מחדש על כל התקן
REQUIRED = {
    "ImplicitPolicyTarget": "block",
    "PresentDevicePolicy": "apply-policy",  # 'keep' would survive a restart
    "InsertedDevicePolicy": "apply-policy",
}
# שדות שרק root מורשה להופיע בהם
ONLY_ROOT = ("IPCAllowedUsers", "IPCAllowedGroups")


# בודקת את תוכן קובץ ההגדרות ומחזירה רשימת בעיות (ריקה = תקין).
def check_config(text: str, acl_files: list[str]) -> list[str]:
    values = {}
    # קריאת שורות key=value, בלי הערות
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    problems = [f"{k} must be {v}" for k, v in REQUIRED.items() if values.get(k) != v]
    for key in ONLY_ROOT:
        if set(values.get(key, "").split()) - {"root"}:
            problems.append(f"{key} allows more than root")
    problems += [f"IPC access rule for {name}" for name in acl_files
                 if name not in ("root", ":root")]
    return problems


# שירות ה-D-Bus הוא דרך נוספת לשלוט ב-USBGuard, לכן הוא חייב להיות כבוי.
def dbus_bridge_active(systemctl: str = "/usr/bin/systemctl") -> bool:
    try:
        return subprocess.run(
            [systemctl, "is-active", "--quiet", "usbguard-dbus.service"],
            timeout=10, check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired) as error:
        raise UsbGuardError("cannot check usbguard-dbus") from error


# הבדיקה המלאה מול הקבצים במערכת. אם אי אפשר לקרוא - זו בעיה.
def check(config_dir: Path = Path("/etc/usbguard")) -> list[str]:
    try:
        text = (config_dir / "usbguard-daemon.conf").read_text()
        acl = config_dir / "IPCAccessControl.d"
        names = sorted(p.name for p in acl.iterdir()) if acl.is_dir() else []
        problems = check_config(text, names)
        if dbus_bridge_active():
            problems.append("usbguard-dbus is running")
    except (OSError, UsbGuardError) as error:
        return [f"cannot read usbguard configuration: {type(error).__name__}"]
    return problems
