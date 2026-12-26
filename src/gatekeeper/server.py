# שירות ה-root: לולאה בתהליכון יחיד, כך שפעולות לא מתערבבות.
# לקוח איטי לא חוסם את הלולאה, ופקיעה נבדקת לפחות כל poll_seconds.

"""The root service: a single threaded loop, so operations never interleave.

Clients that are slow to send do not block the loop, and expiry is checked at
least every `poll_seconds`.
"""

import os
import selectors
import signal
import socket
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from gatekeeper import preconditions, protocol
from gatekeeper.auth import Identity, identify
from gatekeeper.clock import boot_id
from gatekeeper.config import load
from gatekeeper.db import open_database
from gatekeeper.notify import notify
from gatekeeper.service import Gatekeeper
from gatekeeper.usbguard.cli import CliUsbGuard

# מגבלות נגד הצפה: סה"כ חיבורים, לכל משתמש, ולמשתמשים בלי תפקיד
MAX_CLIENTS = 32
MAX_PER_USER = 4
MAX_OUTSIDERS = 8  # users without a role cannot take all the slots
CLIENT_SECONDS = 5


# חיבור פתוח: מי זה, עד מתי מחכים לו, ומה כבר התקבל.
@dataclass
class Client:
    identity: Identity
    deadline: float
    data: bytes = b""


# האם יש למשתמש תפקיד כלשהו.
def _has_role(identity: Identity) -> bool:
    return identity.requester or identity.approver


# יוצרת את סוקט ה-Unix שעליו השירות מקשיב.
def listen(path: Path) -> socket.socket:
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    # Anyone may connect; roles are checked from kernel credentials on accept.
    # כולם יכולים להתחבר; ההרשאה נבדקת אחר כך לפי זהות מהקרנל
    path.chmod(0o666)
    server.listen(16)
    server.setblocking(False)
    return server


# ניהול החיבורים מעל אובייקט ה-Gatekeeper.
class Server:
    # רושם את הסוקט הראשי ב-selector.
    def __init__(self, gatekeeper: Gatekeeper, server: socket.socket,
                 identify_peer=identify) -> None:
        self.gatekeeper = gatekeeper
        self.server = server
        self.identify_peer = identify_peer
        self.selector = selectors.DefaultSelector()
        self.selector.register(server, selectors.EVENT_READ)
        self.clients: dict[socket.socket, Client] = {}
        self._denied: dict[int, float] = {}

    # חיבור חדש: מזהים את המשתמש ואוכפים את המגבלות.
    def _accept(self) -> None:
        conn, _ = self.server.accept()
        conn.settimeout(2)
        config = self.gatekeeper.config
        try:
            identity = self.identify_peer(conn, config.users_group,
                                          config.approvers_group)
        except (OSError, KeyError) as error:
            print(f"cannot identify client: {error!r}", file=sys.stderr, flush=True)
            conn.close()
            return
        # חריגה מהמכסה = סוגרים בלי תשובה
        same_user = sum(c.identity.uid == identity.uid for c in self.clients.values())
        outsiders = sum(not _has_role(c.identity) for c in self.clients.values())
        if (len(self.clients) >= MAX_CLIENTS or same_user >= MAX_PER_USER
                or (not _has_role(identity) and outsiders >= MAX_OUTSIDERS)):
            conn.close()
            return
        self.clients[conn] = Client(identity, time.monotonic() + CLIENT_SECONDS)
        self.selector.register(conn, selectors.EVENT_READ)

    # תשובה למשתמש בלי תפקיד.
    def _refuse(self, identity: Identity) -> dict:
        # Log once a minute per user, so nobody can fill the disk.
        if time.monotonic() - self._denied.get(identity.uid, -60) >= 60:
            self._denied[identity.uid] = time.monotonic()
            self.gatekeeper.audit.record("authorization_denied", uid=identity.uid,
                                         result="denied", detail="no role")
        return {"ok": False, "error": "permission denied"}

    # שליחת תשובה. לקוח שהתנתק לא מפיל את השירות.
    def _reply(self, conn: socket.socket, message: dict) -> None:
        try:
            conn.sendall(protocol.encode(message))
        except OSError:
            pass  # the client went away

    # סגירת חיבור והסרתו מהמעקב.
    def _drop(self, conn: socket.socket) -> None:
        self.selector.unregister(conn)
        del self.clients[conn]
        conn.close()

    # קוראת נתונים, וכשהגיעה שורה שלמה - מבצעת את הפקודה ועונה.
    def _read(self, conn: socket.socket) -> None:
        client = self.clients[conn]
        try:
            chunk = conn.recv(protocol.MAX_REQUEST_BYTES)
        except OSError:
            chunk = b""
        client.data += chunk
        # ניתוק או הודעה גדולה מדי
        if not chunk or len(client.data) > protocol.MAX_REQUEST_BYTES:
            self._drop(conn)
        elif b"\n" in client.data:
            line = client.data.split(b"\n", 1)[0]
            try:
                if _has_role(client.identity):
                    answer = protocol.dispatch(self.gatekeeper, client.identity, line)
                else:
                    answer = self._refuse(client.identity)
            except Exception as error:  # one request must not stop expiry
                print(f"request failed: {error!r}", file=sys.stderr, flush=True)
                answer = {"ok": False, "error": "internal error, see the service log"}
            self._reply(conn, answer)
            self._drop(conn)

    # סיבוב אחד של הלולאה: טיפול באירועים וסגירת חיבורים שפג זמנם.
    def step(self, timeout: float) -> None:
        for key, _ in self.selector.select(timeout):
            if key.fileobj is self.server:
                self._accept()
            elif key.fileobj in self.clients:
                self._read(key.fileobj)
        for conn, client in list(self.clients.items()):
            if time.monotonic() > client.deadline:
                self._drop(conn)


# נקודת הכניסה של השירות. סדר העלייה:
# הגדרות -> מסד נתונים -> התאוששות -> פתיחת הסוקט -> הלולאה.
def main() -> int:
    if os.geteuid() != 0:
        print("the service must run as root", file=sys.stderr)
        return 1
    # קבצים חדשים יהיו נגישים ל-root בלבד
    os.umask(0o077)
    config = load()
    database, moved = open_database(config.database)
    gatekeeper = Gatekeeper(config, CliUsbGuard(), database, boot_id=boot_id(),
                            preconditions=preconditions.check)
    if moved:
        gatekeeper.audit.record("database_corrupt", result="error",
                                detail=f"moved to {moved}")
    # SIGTERM / SIGINT רק מסמנים עצירה, והלולאה יוצאת בצורה מסודרת
    stop: list[int] = []
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda signum, frame: stop.append(signum))

    # קודם מוודאים שהכל סגור
    gatekeeper.recover()  # before any client can connect
    server = Server(gatekeeper, listen(Path(config.runtime_dir) / "gatekeeper.sock"))
    gatekeeper.audit.record("service_started")
    notify("READY=1")
    # מטפלים בלקוחות עד זמן ה-tick הבא
    next_tick = time.monotonic()
    while not stop:
        server.step(max(0.0, next_tick - time.monotonic()))
        if time.monotonic() >= next_tick:
            # A hung or failing tick stops the heartbeat; systemd then restarts
            # us, and startup recovery closes whatever was open.
            gatekeeper.tick()
            notify("WATCHDOG=1")
            next_tick = time.monotonic() + config.poll_seconds
    # עצירה מסודרת: חוסמים מה שנפתח
    gatekeeper.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
