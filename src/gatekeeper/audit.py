"""Audit events go to SQLite and to stderr (which systemd sends to journald)."""

import hashlib
import json
import sqlite3
import sys

from gatekeeper.db import utc_now
from gatekeeper.safe_text import clean

COLUMNS = ("time_utc", "event", "uid", "device_number", "request_id", "result", "detail")


def link(previous: str, values: tuple) -> str:
    """Hash of this row and everything before it."""
    return hashlib.sha256(json.dumps([previous, *values]).encode()).hexdigest()


class Audit:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self._db = connection

    def record(self, event: str, *, uid: int | None = None, device: int | None = None,
               request: int | None = None, result: str = "ok", detail: str = "") -> None:
        detail = clean(detail)
        values = (utc_now(), event, uid, device, request, result, detail)
        chain = ""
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
        print(f"audit event={event} uid={uid} device={device} request={request} "
              f"result={result} detail={detail} chain={chain[:16]}",
              file=sys.stderr, flush=True)

    def verify(self) -> dict:
        previous, count = "", 0
        for row in self._db.execute("SELECT * FROM audit_events ORDER BY id"):
            if not row["chain"] and not previous:
                continue  # written before chaining existed
            if row["chain"] != link(previous, tuple(row[c] for c in COLUMNS)):
                return {"ok": False, "checked": count, "bad_id": row["id"], "head": ""}
            previous, count = row["chain"], count + 1
        return {"ok": True, "checked": count, "bad_id": None, "head": previous[:16]}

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
