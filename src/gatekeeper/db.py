# אחסון ב-SQLite: בקשות, אישורים ויומן ביקורת.
# המסד הוא תיעוד בלבד - מה שפתוח באמת קובע USBGuard.

"""SQLite storage: requests, approvals and the audit log.

The database is a record, not the source of truth about what is open. That is
always USBGuard.
"""

import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

# שלוש טבלאות:
#   requests     - בקשות (pending / approved / rejected / expired / cancelled)
#   approvals    - אישורים (applying / active / ended / failed)
#   audit_events - יומן האירועים
# האינדקס הייחודי מונע שתי בקשות ממתינות של אותו משתמש לאותו התקן.
SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uid INTEGER NOT NULL CHECK (uid > 0),
    device_number INTEGER NOT NULL,
    device_hash TEXT NOT NULL,
    device_name TEXT NOT NULL,
    reason TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN
        ('pending', 'approved', 'rejected', 'expired', 'cancelled')),
    created_utc TEXT NOT NULL,
    created_boot REAL NOT NULL,
    boot_id TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS one_pending_per_user_device
    ON requests (uid, device_number) WHERE state = 'pending';
CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id INTEGER NOT NULL REFERENCES requests(id),
    approver_uid INTEGER NOT NULL CHECK (approver_uid > 0),
    state TEXT NOT NULL CHECK (state IN ('applying', 'active', 'ended', 'failed')),
    deadline_boot REAL NOT NULL,
    boot_id TEXT NOT NULL,
    created_utc TEXT NOT NULL,
    end_reason TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    time_utc TEXT NOT NULL,
    event TEXT NOT NULL,
    uid INTEGER,
    device_number INTEGER,
    request_id INTEGER,
    result TEXT NOT NULL,
    detail TEXT NOT NULL
);
"""


# הזמן הנוכחי ב-UTC בפורמט ISO.
def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# פותחת חיבור, בודקת שלמות, יוצרת טבלאות חסרות ומשדרגת מסד ישן.
def _connect(path: str) -> sqlite3.Connection:
    connection = sqlite3.connect(path, isolation_level=None)  # autocommit
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA synchronous = FULL")  # 'applying' must hit disk
    # בדיקת שלמות: מסד פגום נזרק כשגיאה ומטופל ב-open_database
    if connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
        connection.close()
        raise sqlite3.DatabaseError("integrity check failed")
    connection.executescript(SCHEMA)
    # שדרוג: במסד מהגרסה הראשונה חסרה העמודה chain
    columns = {row[1] for row in connection.execute("PRAGMA table_info(audit_events)")}
    if "chain" not in columns:  # database from the mvp version
        connection.execute("ALTER TABLE audit_events ADD COLUMN chain TEXT NOT NULL DEFAULT ''")
    return connection


# פותחת את המסד. קובץ פגום נשמר בצד ונוצר חדש במקומו.
def open_database(path: str) -> tuple[sqlite3.Connection, str]:
    """Open the database. A damaged file is kept aside and replaced.

    Returns the connection and the path the damaged file was moved to, or "".
    """
    if path != ":memory:":
        Path(path).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # השירות חייב לעלות גם אם המסד נהרס
    try:
        connection, moved = _connect(path), ""
    except sqlite3.DatabaseError:
        moved = f"{path}.corrupt-{int(time.time())}"
        Path(path).rename(moved)
        connection, moved = _connect(path), moved
    # רק root יכול לקרוא ולכתוב (0600)
    if path != ":memory:":
        Path(path).chmod(0o600)
    return connection, moved
