# הממשק שהשירות צריך מ-USBGuard. מי שאוכף את החסימה בפועל הוא תמיד USBGuard בלבד.
# יש שני מימושים: cli.py (אמיתי) ו-fake.py (בזיכרון, לבדיקות).

"""What the service needs from USBGuard. USBGuard remains the only enforcer."""

from typing import Protocol

from gatekeeper.device import Device


# פעולה מול USBGuard נכשלה, או שלא הצלחנו לאמת שהצליחה.
class UsbGuardError(Exception):
    """A USBGuard operation failed or could not be confirmed."""


# Protocol: כל מחלקה עם המתודות האלה מתאימה, בלי לרשת ממנה.
class UsbGuard(Protocol):
    # כל ההתקנים המחוברים כרגע ומצבם.
    def list_devices(self) -> list[Device]: ...

    # פתיחה זמנית של התקן לפי המספר שלו.
    def allow(self, number: int) -> None:
        """Allow until the device is unplugged or the daemon restarts."""

    # חסימת התקן לפי המספר שלו.
    def block(self, number: int) -> None: ...

    # מזהה ההרצה של ה-daemon. כך מגלים שהוא הופעל מחדש או נעצר.
    def instance_id(self) -> str:
        """Changes every time the daemon is (re)started. Empty if not running."""

    # הפעלה מחדש: מבטלת את כל הפתיחות הזמניות.
    def restart(self) -> None:
        """Restart the daemon, which re-applies only the permanent policy."""

    # ה-hash של ההתקנים שמותרים קבוע לפי קובץ הכללים.
    def permanent_allow_hashes(self) -> set[str]: ...
