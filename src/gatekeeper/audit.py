# יומן ביקורת: כל אירוע נכתב ל-SQLite וגם ל-stderr (שמגיע ל-journald).
# הרשומות משורשרות ב-hash: כל שורה תלויה בקודמת, כך שעריכה או מחיקה מתגלות.

"""Audit events go to SQLite and to stderr (which systemd sends to journald)."""

import hashlib
import json
import sqlite3
import sys

from gatekeeper.db import utc_now
from gatekeeper.safe_text import clean

# סדר העמודות. משמש גם לחישוב ה-hash, לכן אסור לשנות אותו
COLUMNS = ("time_utc", "event", "uid", "device_number", "request_id", "result", "detail")


# ה-hash של השורה הנוכחית יחד עם ה-hash של קודמתה.
def link(previous: str, values: tuple) -> str:
    """Hash of this row and everything before it."""
    return hashlib.sha256(json.dumps([previous, *values]).encode()).hexdigest()


# כתיבה, קריאה ואימות של היומן.
class Audit:
    # מקבל חיבור פתוח למסד.
    def __init__(self, connection: sqlite3.Connection) -> None:
        self._db = connection

    # רושמת אירוע. לעולם לא זורקת על כישלון כתיבה למסד.
    def record(self, event: str, *, uid: int | None = None, device: int | None = None,
               request: int | None = None, result: str = "ok", detail: str = "") -> None:
        # הטקסט יכול להגיע מההתקן או מהמשתמש, לכן מנקים תווי בקרה
        detail = clean(detail)
        values = (utc_now(), event, uid, device, request, result, detail)
        chain = ""
        # משרשרים לשורה האחרונה ושומרים
        try:
            row = self._db.execute(
                "SELECT chain FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
            chain = link(row[0] if row else "", values)
            self._db.execute(
                f"INSERT INTO audit_events ({', '.join(COLUMNS)}, chain)"
                " VALUES (?,?,?,?,?,?,?,?)", (*values, chain))
        except sqlite3.Error as error:
            # A logging failure must never stop a block from happening.
            print(f"audit write failed: {error}", file=sys.stderr, flush=True)
        # journald (possibly forwarded off the machine) keeps the chain head.
        # עותק גם ליומן המערכת, עם תחילת ה-hash כעוגן חיצוני
        print(f"audit event={event} uid={uid} device={device} request={request} "
              f"result={result} detail={detail} chain={chain[:16]}",
              file=sys.stderr, flush=True)

    # עוברת על כל היומן ומחשבת מחדש את השרשרת. מחזירה את השורה השבורה הראשונה.
    def verify(self) -> dict:
        previous, count = "", 0
        for row in self._db.execute("SELECT * FROM audit_events ORDER BY id"):
            if not row["chain"] and not previous:
                continue  # written before chaining existed
            if row["chain"] != link(previous, tuple(row[c] for c in COLUMNS)):
                return {"ok": False, "checked": count, "bad_id": row["id"], "head": ""}
            previous, count = row["chain"], count + 1
        return {"ok": True, "checked": count, "bad_id": None, "head": previous[:16]}

    # מחזירה את האירועים האחרונים (עד 500), מהישן לחדש.
    def read(self, last: int = 50, uid: int | None = None) -> list[dict]:
        query = "SELECT * FROM audit_events"
        values: list[object] = []
        if uid is not None:
            query += " WHERE uid = ?"
            values.append(uid)
        query += " ORDER BY id DESC LIMIT ?"
        values.append(max(1, min(last, 500)))
        rows = self._db.execute(query, values).fetchall()
        return [{c: row[c] for c in COLUMNS} for row in reversed(rows)]
