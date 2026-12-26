# פענוח הפלט של `usbguard list-devices` לאובייקטים מסוג Device.
# חשוב: כל מה שבתוך מרכאות (שם, מספר סידורי) מגיע מההתקן עצמו,
# ולכן הוא לא אמין - התקן זדוני יכול לכתוב שם כל טקסט.

"""Parsing of `usbguard list-devices` output.

Everything inside a device line that is quoted comes from the device itself and
is therefore untrusted.
"""

import re
from dataclasses import dataclass

# תחילת שורה: מספר ההתקן והמצב שלו, לדוגמה '15: block '
_HEAD = re.compile(r"^(\d+): (allow|block|reject) ")
# A token is a quoted string (with backslash escapes), a brace, or a bare word.
_TOKEN = re.compile(r'"((?:[^"\\]|\\.)*)"|([{}])|([^\s{}"]+)')
_KEYS = {
    "id", "serial", "name", "hash", "parent-hash", "via-port",
    "with-interface", "with-connect-type",
}


# נזרקת כשהפלט לא נראה כמו שציפינו. עדיף להיכשל מאשר לנחש.
class ParseError(ValueError):
    """The output did not look like a USBGuard device list."""


# התקן USB אחד כפי ש-USBGuard מדווח עליו. קפוא (frozen): לא משנים אותו, קוראים מחדש.
# number - מזהה זמני, משתנה כש-USBGuard מופעל מחדש
# target - המצב: allow / block / reject
# hash   - טביעת אצבע של ההתקן, לפיה מוודאים שזה אותו התקן
# interfaces - הממשקים בפורמט class:subclass:protocol
@dataclass(frozen=True)
class Device:
    number: int
    target: str
    vid_pid: str = ""
    serial: str = ""
    name: str = ""
    hash: str = ""
    port: str = ""
    interfaces: tuple[str, ...] = ()

    # רק מספרי המחלקה (class) של הממשקים. 03=קלט, 08=אחסון, 09=רכזת.
    @property
    def classes(self) -> set[str]:
        return {i.split(":")[0] for i in self.interfaces}

    # התקן שהוא גם מקלדת/עכבר וגם משהו נוסף - חשוד כ-BadUSB.
    @property
    def keyboard_plus(self) -> bool:
        """Input device combined with something else: the classic BadUSB shape."""
        return "03" in self.classes and len(self.classes - {"09"}) > 1

    # האם ההתקן פתוח כרגע.
    @property
    def allowed(self) -> bool:
        return self.target == "allow"


# מפרקת את חלק המאפיינים של שורה למילון: מפתח -> רשימת ערכים.
# לדוגמה: id 1234:5678 name "stick" with-interface { 08:06:50 }
def parse_attributes(text: str) -> dict[str, list[str]]:
    """Split the attribute part of a device or rule line into key -> values."""
    result: dict[str, list[str]] = {}
    key = None
    in_braces = False
    # עוברים אסימון אחר אסימון: מחרוזת במרכאות, סוגר מסולסל או מילה רגילה
    for match in _TOKEN.finditer(text):
        quoted, brace, bare = match.groups()
        if brace:
            in_braces = brace == "{"
        # מילה נחשבת מפתח רק אם היא לא במרכאות ולא בתוך { }, כך ששם התקן
        # כמו "hash" לא יכול להתחזות למאפיין אמיתי
        elif bare is not None and not in_braces and bare in _KEYS:
            key = bare
            result[key] = []
        elif key is not None:
            result[key].append(quoted if quoted is not None else bare)
    return result


# הופכת שורה אחת לאובייקט Device, או זורקת ParseError.
def parse_device(line: str) -> Device:
    head = _HEAD.match(line)
    if not head:
        raise ParseError(f"unrecognised device line: {line[:80]!r}")
    attrs = parse_attributes(line[head.end():])

    # הערך הראשון של מפתח, או מחרוזת ריקה אם אינו קיים
    def one(key: str) -> str:
        return attrs.get(key, [""])[0] if attrs.get(key) else ""

    device = Device(
        number=int(head.group(1)),
        target=head.group(2),
        vid_pid=one("id"),
        serial=one("serial"),
        name=one("name"),
        hash=one("hash"),
        port=one("via-port"),
        interfaces=tuple(attrs.get("with-interface", ())),
    )
    # בלי hash אי אפשר לוודא את זהות ההתקן, ולכן לא ממשיכים
    if not device.hash:
        raise ParseError(f"device {device.number} has no hash")
    return device


# מפענחת את כל הפלט, שורה לכל התקן.
def parse_devices(output: str) -> list[Device]:
    return [parse_device(line) for line in output.splitlines() if line.strip()]
