# המימוש האמיתי של הממשק: מריץ את הפקודות usbguard ו-systemctl.
# ללא shell (אין הזרקת פקודות), ותמיד עם timeout כדי שהשירות לא ייתקע.

"""USBGuard through its command line tools. No shell, always with a timeout."""

import subprocess

from gatekeeper.device import Device, ParseError, parse_attributes, parse_devices
from gatekeeper.usbguard.base import UsbGuardError

# זמני המתנה מרביים בשניות
TIMEOUT = 10
RESTART_TIMEOUT = 30


# USBGuard דרך כלי שורת הפקודה.
class CliUsbGuard:
    # נתיבים מלאים לכלים, כדי לא להיות תלויים ב-PATH.
    def __init__(self, usbguard: str = "/usr/bin/usbguard",
                 systemctl: str = "/usr/bin/systemctl") -> None:
        self._usbguard = usbguard
        self._systemctl = systemctl

    # מריצה פקודה ומחזירה את הפלט. כל כישלון הופך ל-UsbGuardError.
    def _run(self, argv: list[str], timeout: int = TIMEOUT) -> str:
        try:
            # env נקי: שפה קבועה ובלי משתני סביבה מבחוץ, כדי שהפלט יהיה צפוי
            result = subprocess.run(
                argv, capture_output=True, text=True, errors="replace",
                timeout=timeout, env={"LC_ALL": "C.UTF-8"}, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise UsbGuardError(f"{argv[0]} {argv[1]}: {type(error).__name__}") from error
        if result.returncode != 0:
            message = result.stderr.strip()[:200]
            raise UsbGuardError(f"{argv[0]} {argv[1]}: exit {result.returncode}: {message}")
        return result.stdout

    # רשימת ההתקנים. גם פלט לא מובן נחשב כישלון.
    def list_devices(self) -> list[Device]:
        try:
            return parse_devices(self._run([self._usbguard, "list-devices"]))
        except ParseError as error:
            raise UsbGuardError(str(error)) from error

    # פותחת התקן זמנית (עד ניתוק או הפעלה מחדש).
    def allow(self, number: int) -> None:
        # Never pass -p: an approval must not reach the rules file.
        self._run([self._usbguard, "allow-device", str(int(number))])

    # חוסמת התקן.
    def block(self, number: int) -> None:
        self._run([self._usbguard, "block-device", str(int(number))])

    # InvocationID של השירות ב-systemd. מחרוזת ריקה אם הוא לא פעיל.
    def instance_id(self) -> str:
        output = self._run([
            self._systemctl, "show", "usbguard.service",
            "--property=ActiveState", "--property=InvocationID",
        ])
        # הפלט הוא שורות key=value
        values = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
        if values.get("ActiveState") != "active":
            return ""
        return values.get("InvocationID", "")

    # מפעילה מחדש את usbguard, וכך חוזרים למדיניות הקבועה בלבד.
    def restart(self) -> None:
        # reset-failed also clears systemd's start-rate counter, so repeated
        # recoveries cannot leave the enforcer stopped.
        try:
            self._run([self._systemctl, "reset-failed", "usbguard.service"])
        except UsbGuardError:
            pass  # not loaded as failed; restart below reports real problems
        self._run([self._systemctl, "restart", "usbguard.service"], RESTART_TIMEOUT)

    # אוספת את ה-hash מכל כלל מסוג allow בקובץ הכללים.
    def permanent_allow_hashes(self) -> set[str]:
        hashes: set[str] = set()
        for line in self._run([self._usbguard, "list-rules"]).splitlines():
            # כל שורה נראית כך: '3: allow id ...'. מורידים את המספר שבהתחלה
            _, _, rule = line.partition(": ")
            if rule.startswith("allow "):
                hashes.update(parse_attributes(rule).get("hash", []))
        return hashes
