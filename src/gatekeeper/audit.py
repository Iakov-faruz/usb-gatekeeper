"""Audit events go to SQLite and to stderr (which systemd sends to journald)."""

import sqlite3
import sys

from gatekeeper.db import utc_now
from gatekeeper.safe_text import clean

COLUMNS = ("time_utc", "event", "uid", "device_number", "request_id", "result", "detail")


class Audit:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self._db = connection

    def record(self, event: str, *, uid: int | None = None, device: int | None = None,
               request: int | None = None, result: str = "ok", detail: str = "") -> None:
        detail = clean(detail)
        print(f"audit event={event} uid={uid} device={device} request={request} "
              f"result={result} detail={detail}", file=sys.stderr, flush=True)
        try:
            self._db.execute(
                f"INSERT INTO audit_events ({', '.join(COLUMNS)}) VALUES (?,?,?,?,?,?,?)",
                (utc_now(), event, uid, device, request, result, detail),
            )
        except sqlite3.Error as error:
            # A logging failure must never stop a block from happening.
            print(f"audit write failed: {error}", file=sys.stderr, flush=True)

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
