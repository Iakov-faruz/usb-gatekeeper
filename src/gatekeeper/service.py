# ליבת המערכת: בקשות ואישורים זמניים מעל USBGuard.
#
# מסלול רגיל:  request (המשתמש) -> approve (מאשר אחר) -> ההתקן נפתח -> פקיעה -> חסימה
# עקרונות:
#   * USBGuard הוא מקור האמת לגבי מה פתוח, לא מסד הנתונים
#   * אחרי כל פתיחה או חסימה קוראים מחדש ומוודאים שקרה
#   * בכל ספק חוזרים למדיניות הקבועה: מפעילים את USBGuard מחדש (recover)
# הקריאות מגיעות אחת אחרי השנייה מלולאת השרת, ולכן אין צורך בנעילות.

"""Requests and time limited approvals on top of USBGuard.

Calls are serialised by the server loop, so no two operations interleave.
"""

import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass

from gatekeeper.audit import Audit
from gatekeeper.auth import Identity
from gatekeeper.clock import boot_seconds, wall_offset
from gatekeeper.config import Config
from gatekeeper.db import utc_now
from gatekeeper.device import Device
from gatekeeper.safe_text import clean
from gatekeeper.usbguard.base import UsbGuard, UsbGuardError

# RETRY_SECONDS      - כמה לחכות לפני ניסיון התאוששות נוסף
# CLOCK_JUMP_SECONDS - קפיצה בשעון שמעליה נרשמת ביומן
RETRY_SECONDS = 30
CLOCK_JUMP_SECONDS = 5

# מצבי השירות: ACTIVE תקין, UNAVAILABLE אין USBGuard,
# RECOVERY_FAILED ההתאוששות נכשלה, RECOVERY בתהליך
ACTIVE = "active"
UNAVAILABLE = "unavailable"
RECOVERY_FAILED = "recovery_failed"
RECOVERY = "recovery"

# ההודעה שמוצגת למשתמש בכל מצב שאינו תקין
WARNINGS = {
    UNAVAILABLE: "USBGuard is not available. Blocking is NOT guaranteed; "
                 "a device approved earlier may still be open.",
    RECOVERY_FAILED: "Recovery failed. New requests are refused and a device "
                     "approved earlier may still be open.",
    RECOVERY: "Recovery in progress.",
}


# הבקשה לא בוצעה. ההודעה מוצגת למשתמש, אז היא לא חושפת פרטים פנימיים.
class Refused(Exception):
    """The request was not carried out. The message is shown to the caller."""


# 'השאלה': אישור שאולי פתוח כרגע. נשמר בזיכרון, כך שהפקיעה
# עובדת גם אם מסד הנתונים נפגע. deadline הוא בשעון ה-boot.
@dataclass
class Lease:
    """An approval that may be open right now. Kept in memory so that expiry
    does not depend on the database."""

    number: int
    hash: str
    deadline: float
    request_id: int
    overdue_logged: bool = False


# כל הפעולות והמצב של השירות.
class Gatekeeper:
    # כל התלויות (שעון, sleep, בדיקות מקדימות) מוזרקות מבחוץ,
    # כדי שהבדיקות יוכלו להחליף אותן. מתחילים במצב RECOVERY.
    def __init__(self, config: Config, guard: UsbGuard, db: sqlite3.Connection,
                 *, boot_id: str, clock: Callable[[], float] = boot_seconds,
                 preconditions: Callable[[], list[str]] = list,
                 sleep: Callable[[float], None] = time.sleep,
                 offset: Callable[[], float] = wall_offset) -> None:
        self.config = config
        self.guard = guard
        self.db = db
        self.audit = Audit(db)
        self.boot_id = boot_id
        self.clock = clock
        self.preconditions = preconditions
        self.sleep = sleep
        self.state = RECOVERY
        self.problem = ""
        # approval_id -> Lease
        self.leases: dict[int, Lease] = {}
        self._instance = ""
        self._clean_instance = ""  # restarted by us, nothing approved since
        self._retry_at = 0.0
        self._seen_blocked: set[int] = set()
        self._present: dict[int, str] | None = None  # number -> name
        self.offset = offset
        self._offset = offset()

    # ---- recovery ---------------------------------------------------------

    # מחזירה את USBGuard למדיניות הקבועה, מוודאת, ורק אז מקבלת בקשות.
    # זו 'רשת הביטחון' של המערכת. מחזירה True אם הצליחה.
    def recover(self) -> bool:
        """Return USBGuard to its permanent policy, verify, then accept requests.

        Success is decided by what USBGuard reports, never by the database: a
        lost or empty database does not mean nothing was approved.
        """
        self.state = RECOVERY
        self.audit.record("recovery_started")
        try:
            self._reset_enforcer()
            self._verify_enforcer()
        except (UsbGuardError, sqlite3.Error) as error:
            # נכשל: מסרבים לבקשות חדשות, ו-tick ינסה שוב מאוחר יותר
            self.state = RECOVERY_FAILED
            self.problem = str(error)
            self._retry_at = self.clock() + RETRY_SECONDS
            self.audit.record("recovery_failed", result="error", detail=str(error))
            return False
        self.state = ACTIVE
        self.problem = ""
        self.audit.record("recovery_completed")
        return True

    # מפעילה את USBGuard מחדש, אלא אם כבר הפעלנו אותו ומאז לא אושר כלום
    def _reset_enforcer(self) -> None:
        if not self._clean_instance or self.guard.instance_id() != self._clean_instance:
            self.guard.restart()
            self._clean_instance = self.guard.instance_id()

    # מוודאת שאחרי ההפעלה מחדש אין שום פתיחה זמנית, ומאפסת את הרשומות.
    def _verify_enforcer(self) -> None:
        devices = self._list_after_restart()
        permanent = self.guard.permanent_allow_hashes()
        # מה שנפתח זמנית: לפי מסד הנתונים וגם לפי הזיכרון (אחד מהם יכול להיות חסר)
        rows = self.db.execute(
            "SELECT r.device_hash FROM approvals a JOIN requests r ON r.id = a.request_id"
            " WHERE a.state IN ('applying', 'active')").fetchall()
        temporary = {row[0] for row in rows} | {l.hash for l in self.leases.values()}
        # התקן שעדיין פתוח ואינו ברשימה הקבועה = ההתאוששות לא הצליחה
        still_open = [d for d in devices
                      if d.allowed and d.hash in temporary - permanent]
        if still_open:
            self._clean_instance = ""  # the next attempt must restart again
            raise UsbGuardError(f"device {still_open[0].number} is still allowed")
        # גם התצורה של USBGuard חייבת להיות בטוחה
        problems = self.preconditions()
        if problems:
            raise UsbGuardError("; ".join(problems))
        self._instance = self.guard.instance_id()
        if not self._instance:
            raise UsbGuardError("usbguard is not running")
        # סוגרים את כל האישורים והבקשות הקודמים
        # Device numbers change with the daemon, so nothing old can be reused.
        self.db.execute("UPDATE approvals SET state = 'ended', end_reason = 'recovery'"
                        " WHERE state IN ('applying', 'active')")
        self.db.execute("UPDATE requests SET state = 'cancelled' WHERE state = 'pending'")
        self.leases.clear()
        self._seen_blocked.clear()  # numbers change with the daemon
        self._present = None

    # אחרי הפעלה מחדש ה-daemon צריך רגע לעלות: עד 20 ניסיונות, חצי שנייה ביניהם.
    def _list_after_restart(self) -> list[Device]:
        for attempt in range(20):
            try:
                return self.guard.list_devices()
            except UsbGuardError:
                if attempt == 19:
                    raise
                self.sleep(0.5)
        raise AssertionError("unreachable")

    # ---- periodic work ----------------------------------------------------

    # העבודה המחזורית (כל poll_seconds): פקיעה, ניתוקים, שינויים מבחוץ.
    # הסדר חשוב: קודם בודקים ש-USBGuard תקין, ורק אז מטפלים בהתקנים.
    def tick(self) -> None:
        """Expire approvals, follow unplugging and notice USBGuard changes."""
        self._note_clock_change()
        # אחרי התאוששות שנכשלה: רק מתעדים איחורים ומנסים שוב
        if self.state == RECOVERY_FAILED:
            self._note_overdue()
            if self.clock() >= self._retry_at:
                self.recover()
            return
        try:
            # האם USBGuard נעצר, חזר או הופעל מחדש מאז הבדיקה הקודמת?
            instance = self.guard.instance_id()
            if self.state == UNAVAILABLE:
                if instance:
                    self.recover()
                else:
                    self._note_overdue()
                return
            if instance != self._instance:
                if not instance:
                    self._lost("usbguard stopped")
                else:
                    self.audit.record("usbguard_restarted")
                    self.recover()
                return
            devices = {d.number: d for d in self.guard.list_devices()}
        except UsbGuardError as error:
            self._lost(str(error))
            self._note_overdue()
            return
        # מכאן USBGuard תקין: תיעוד חיבורים, פתיחות ידניות, אישורים ובקשות
        self._note_connections(devices)
        if not self._revert_manual_allows(devices):
            return
        self._follow_leases(devices)
        self._follow_requests(devices)

    # מתעדת אם מישהו הזיז את שעון המערכת (המועדים עצמם לא מושפעים).
    def _note_clock_change(self) -> None:
        """Deadlines ignore the wall clock, but the log's timestamps do not."""
        now = self.offset()
        if abs(now - self._offset) >= CLOCK_JUMP_SECONDS:
            self.audit.record("clock_changed",
                              detail=f"wall clock moved {now - self._offset:+.0f} seconds")
        self._offset = now

    # משווה לרשימה הקודמת ורושמת ביומן מה חובר ומה נותק.
    def _note_connections(self, devices: dict[int, Device]) -> None:
        current = {n: f"{d.name} if={' '.join(d.interfaces)}" for n, d in devices.items()}
        if self._present is not None:  # the first look is not a connection
            for number in current.keys() - self._present.keys():
                self.audit.record("device_connected", device=number,
                                  result=devices[number].target, detail=current[number])
            for number in self._present.keys() - current.keys():
                self.audit.record("device_disconnected", device=number,
                                  detail=self._present[number])
        self._present = current

    # עוברת למצב UNAVAILABLE ורושמת ביומן פעם אחת בלבד.
    def _lost(self, detail: str) -> None:
        if self.state != UNAVAILABLE:
            self.state = UNAVAILABLE
            self.problem = detail
            self._clean_instance = ""
            self.audit.record("usbguard_unavailable", result="error", detail=detail)

    # אישור שזמנו עבר אבל אי אפשר לחסום: מתעדים אזהרה, פעם אחת לכל אישור.
    def _note_overdue(self) -> None:
        for lease in self.leases.values():
            if lease.deadline <= self.clock() and not lease.overdue_logged:
                lease.overdue_logged = True
                self.audit.record("expiry_not_enforced", device=lease.number,
                                  request=lease.request_id, result="error",
                                  detail="device may still be open")

    # סוגרת אישורים שהסתיימו: ניתוק, חסימה מבחוץ, או שעבר הזמן.
    def _follow_leases(self, devices: dict[int, Device]) -> None:
        for approval_id, lease in list(self.leases.items()):
            device = devices.get(lease.number)
            # ההתקן נותק, או שאותו מספר שייך עכשיו להתקן אחר
            if device is None or device.hash != lease.hash:
                self._end(approval_id, "disconnected", "approval_ended")
            elif not device.allowed:
                self._end(approval_id, "blocked outside gatekeeper", "approval_ended")
            # פג הזמן: חוסמים. אם החסימה נכשלה - הפעלה מחדש של USBGuard
            elif lease.deadline <= self.clock():
                try:
                    self._block(lease.number)
                except UsbGuardError as error:
                    self.audit.record("block_failed", device=lease.number,
                                      result="error", detail=str(error))
                    self._clean_instance = ""
                    self.recover()  # restarting re-applies the blocking policy
                    return
                self._end(approval_id, "expired", "approval_expired")

    # התקן שנפתח מאחורי הגב של המערכת (למשל usbguard allow-device) נחסם שוב.
    # מחזירה False אם הופעלה התאוששות, ואז tick צריך לעצור.
    def _revert_manual_allows(self, devices: dict[int, Device]) -> bool:
        """Block a device that was opened around us, e.g. `usbguard allow-device`.

        Only a change from blocked to allowed counts, so the permanent policy is
        never fought. Keyboards, mice and hubs are reported but left open, so an
        administrator cannot be locked out. Returns False if recovery ran.
        """
        leased = {lease.number for lease in self.leases.values()}
        for number, device in devices.items():
            # זוכרים מי נראה חסום, כי רק מעבר מחסום לפתוח נחשב חשוד
            if not device.allowed:
                self._seen_blocked.add(number)
                continue
            if number in leased or number not in self._seen_blocked:
                continue
            self._seen_blocked.discard(number)
            try:
                # משאירים פתוח אם: יש כלל קבוע, או שכל הממשקים הם קלט/רכזת
                # (כדי לא לנעול את המנהל בחוץ), או שהאפשרות כבויה בהגדרות
                permanent = device.hash in self.guard.permanent_allow_hashes()
                essential = bool(device.interfaces) and all(
                    i.startswith(("03:", "09:")) for i in device.interfaces)
                if permanent or essential or not self.config.revert_manual_allow:
                    self.audit.record("manual_allow", device=number, result="kept",
                                      detail="permanent rule" if permanent else device.name)
                    continue
                self._block(number)
                self._seen_blocked.add(number)
                self.audit.record("manual_allow", device=number, result="blocked",
                                  detail=device.name)
            except UsbGuardError as error:
                self.audit.record("block_failed", device=number, result="error",
                                  detail=str(error))
                self._clean_instance = ""
                self.recover()
                return False
        return True

    # מבטלת בקשות ממתינות שההתקן שלהן נותק, או שפג תוקפן.
    def _follow_requests(self, devices: dict[int, Device]) -> None:
        ttl = self.config.pending_ttl_minutes * 60
        for row in self.db.execute(
                "SELECT * FROM requests WHERE state = 'pending'").fetchall():
            device = devices.get(row["device_number"])
            if device is None or device.hash != row["device_hash"]:
                self._close_request(row, "cancelled", "device disconnected")
            elif row["boot_id"] != self.boot_id or self.clock() - row["created_boot"] > ttl:
                self._close_request(row, "expired", "not approved in time")

    # מעדכנת מצב של בקשה ורושמת ביומן.
    def _close_request(self, row: sqlite3.Row, state: str, why: str) -> None:
        self.db.execute("UPDATE requests SET state = ? WHERE id = ?", (state, row["id"]))
        self.audit.record(f"request_{state}", uid=row["uid"], request=row["id"],
                          device=row["device_number"], detail=why)

    # מסיימת אישור: מסירה מהזיכרון, מעדכנת במסד ורושמת ביומן.
    def _end(self, approval_id: int, reason: str, event: str,
             uid: int | None = None) -> None:
        lease = self.leases.pop(approval_id)
        # תקלה במסד הנתונים לא עוצרת את הסגירה, רק מתועדת
        try:
            self.db.execute("UPDATE approvals SET state = 'ended', end_reason = ?"
                            " WHERE id = ?", (reason, approval_id))
        except sqlite3.Error as error:
            self.audit.record("database_error", result="error", detail=str(error))
        self.audit.record(event, uid=uid, device=lease.number,
                          request=lease.request_id, detail=reason)

    # קוראת מ-USBGuard את מצבו העדכני של התקן, או None אם אינו מחובר.
    def _device(self, number: int) -> Device | None:
        return next((d for d in self.guard.list_devices() if d.number == number), None)

    # חוסמת ומוודאת שההתקן באמת נחסם.
    def _block(self, number: int) -> None:
        self.guard.block(number)
        device = self._device(number)
        if device is not None and device.allowed:
            raise UsbGuardError(f"device {number} is still allowed after block")

    # לפני עצירת השירות: חוסמת כל מה שנפתח באישור.
    def shutdown(self) -> None:
        """Close what is open before the service stops."""
        for approval_id, lease in list(self.leases.items()):
            try:
                self._block(lease.number)
                self._end(approval_id, "service stopped", "approval_ended")
            except UsbGuardError as error:
                self.audit.record("block_failed", device=lease.number,
                                  result="error", detail=str(error))
                self._clean_instance = ""
                self.recover()
                break
        self.audit.record("service_stopped")

    # ---- commands ---------------------------------------------------------

    # בדיקת הרשאה. כל סירוב נרשם ביומן.
    def _require(self, identity: Identity, allowed: bool, action: str) -> None:
        if not allowed:
            self.audit.record("authorization_denied", uid=identity.uid,
                              result="denied", detail=action)
            raise Refused("permission denied")

    # פעולות שינוי מותרות רק כשהשירות תקין ותצורת USBGuard בטוחה.
    def _require_active(self) -> None:
        if self.state != ACTIVE:
            raise Refused(WARNINGS[self.state])
        problems = self.preconditions()  # e.g. a package update re-added an ACL
        if problems:
            self.audit.record("unsafe_configuration", result="denied",
                              detail="; ".join(problems))
            raise Refused("USBGuard configuration is unsafe: " + "; ".join(problems))

    # מצב השירות, אזהרה ופירוט התקלה.
    def status(self) -> dict:
        return {"state": self.state, "warning": WARNINGS.get(self.state, ""),
                "problem": clean(self.problem)}

    # פקודת list: התקנים, בקשות ממתינות ואישורים פתוחים.
    def list(self, identity: Identity) -> dict:
        self._require(identity, identity.requester or identity.approver, "list")
        answer = self.status() | {"devices": [], "requests": [], "approvals": []}
        try:
            devices = self.guard.list_devices()
        except UsbGuardError:
            return answer
        answer["devices"] = [
            {"id": d.number, "state": d.target, "vid_pid": clean(d.vid_pid),
             "name": clean(d.name), "serial": clean(d.serial),
             "interfaces": [clean(i) for i in d.interfaces],
             "keyboard_plus": d.keyboard_plus} for d in devices]
        query = "SELECT id, uid, device_number, device_name, reason FROM requests" \
                " WHERE state = 'pending'"
        # מי שאינו מאשר רואה רק את הבקשות שלו
        values: tuple = ()
        if not identity.approver:
            query, values = query + " AND uid = ?", (identity.uid,)
        answer["requests"] = [dict(r) for r in self.db.execute(query, values)]
        answer["approvals"] = [
            {"id": l.number, "request": l.request_id,
             "seconds_left": max(0, int(l.deadline - self.clock()))}
            for l in self.leases.values()]
        return answer

    # פקודת request: משתמש מבקש גישה להתקן חסום. כאן שום דבר לא נפתח.
    def request(self, identity: Identity, device_number: int, reason: str) -> dict:
        self._require(identity, identity.requester, "request")
        self._require_active()
        # בדיקות: אורך הסיבה, ההתקן קיים וחסום, סוג מותר, ומכסת בקשות
        reason = reason.strip()
        if not self.config.min_reason <= len(reason) <= self.config.max_reason:
            raise Refused(f"reason must be {self.config.min_reason}-"
                          f"{self.config.max_reason} characters")
        device = self._device(device_number)
        if device is None:
            raise Refused("no such device")
        if device.allowed:
            raise Refused("device is already allowed")
        # אם הוגדרה רשימת מחלקות - כל הממשקים של ההתקן חייבים להיות בתוכה
        allowed = set(self.config.allowed_classes)
        if allowed and not (device.classes and device.classes <= allowed):
            self.audit.record("policy_denied", uid=identity.uid, device=device.number,
                              result="denied", detail=" ".join(device.interfaces))
            raise Refused("policy does not allow requesting this type of device")
        count = self.db.execute("SELECT count(*) FROM requests WHERE uid = ? AND"
                                " state = 'pending'", (identity.uid,)).fetchone()[0]
        if count >= self.config.max_pending_per_user:
            raise Refused("too many pending requests")
        # האינדקס הייחודי במסד מונע בקשה כפולה לאותו התקן
        try:
            cursor = self.db.execute(
                "INSERT INTO requests (uid, device_number, device_hash, device_name,"
                " reason, state, created_utc, created_boot, boot_id)"
                " VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?)",
                (identity.uid, device.number, device.hash, clean(device.name),
                 clean(reason, self.config.max_reason), utc_now(), self.clock(),
                 self.boot_id))
        except sqlite3.IntegrityError:
            raise Refused("you already have a pending request for this device") from None
        self.audit.record("request_created", uid=identity.uid, device=device.number,
                          request=cursor.lastrowid, detail=reason)
        return {"request": cursor.lastrowid}

    # פקודת approve: מאשר פותח התקן לזמן מוגבל. הפעולה הרגישה במערכת.
    # שלבים: בדיקות -> רישום 'applying' -> פתיחה -> אימות -> רישום 'active'.
    def approve(self, identity: Identity, request_id: int, minutes: int,
                accept_risk: bool = False) -> dict:
        self._require(identity, identity.approver, "approve")
        self._require_active()
        row = self.db.execute("SELECT * FROM requests WHERE id = ?",
                              (request_id,)).fetchone()

        # פונקציית עזר: רושמת את הסירוב ביומן ומחזירה את החריגה לזריקה
        def reject(why: str, event: str = "approval_rejected") -> Refused:
            self.audit.record(event, uid=identity.uid, request=request_id,
                              result="denied", detail=why)
            return Refused(why)

        # בדיקות על הבקשה: ממתינה, לא של המאשר עצמו, זמן תקין ולא פגה
        if row is None or row["state"] != "pending":
            raise reject("no such pending request")
        if row["uid"] == identity.uid:
            raise reject("you cannot approve your own request", "self_approval_denied")
        if not self.config.min_minutes <= minutes <= self.config.max_minutes:
            raise reject(f"minutes must be {self.config.min_minutes}-"
                         f"{self.config.max_minutes}")
        if self.clock() - row["created_boot"] > self.config.pending_ttl_minutes * 60:
            self._close_request(row, "expired", "not approved in time")
            raise reject("request expired")
        # בדיקות על ההתקן: אותו daemon, אותו התקן (hash), עדיין חסום
        if self.guard.instance_id() != self._instance:
            raise reject("usbguard changed, try again")
        device = self._device(row["device_number"])
        if device is None or device.hash != row["device_hash"]:
            self._close_request(row, "cancelled", "device disconnected")
            raise reject("device is no longer connected")
        if device.allowed:
            raise reject("device is already allowed")
        # חשד ל-BadUSB דורש אישור מפורש
        if device.keyboard_plus and not accept_risk:
            raise reject("this device is also a keyboard or mouse (possible BadUSB); "
                         "check it, then use --accept-risk")

        # מכאן מתחילה הפתיחה. קודם כותבים לדיסק, ורק אז פותחים
        deadline = self.clock() + minutes * 60
        # Committed before the device is opened, so a crash leaves a trace.
        approval_id = self.db.execute(
            "INSERT INTO approvals (request_id, approver_uid, state, deadline_boot,"
            " boot_id, created_utc) VALUES (?, ?, 'applying', ?, ?, ?)",
            (request_id, identity.uid, deadline, self.boot_id, utc_now())).lastrowid
        self.leases[approval_id] = Lease(device.number, device.hash, deadline, request_id)
        self._clean_instance = ""
        # פותחים, קוראים מחדש לוודא, ומעדכנים את המסד. כל כישלון מבטל את הפתיחה
        try:
            self.guard.allow(device.number)
            after = self._device(device.number)
            if after is None or after.hash != device.hash or not after.allowed:
                raise UsbGuardError("allow could not be confirmed")
            self.db.execute("UPDATE approvals SET state = 'active' WHERE id = ?",
                            (approval_id,))
            self.db.execute("UPDATE requests SET state = 'approved' WHERE id = ?",
                            (request_id,))
        except (UsbGuardError, sqlite3.Error) as error:
            self._undo(approval_id, device.number, str(error))
            raise Refused("approval failed, see the log") from error
        self.audit.record("approval_granted", uid=identity.uid, device=device.number,
                          request=request_id, detail=f"{minutes} minutes")
        self.audit.record("device_allowed", uid=row["uid"], device=device.number,
                          request=request_id)
        return {"device": device.number, "minutes": minutes}

    # ביטול אישור שנכשל באמצע: חוסמים, ואם גם זה נכשל - התאוששות.
    def _undo(self, approval_id: int, number: int, why: str) -> None:
        self.audit.record("allow_failed", device=number, result="error", detail=why)
        try:
            self._block(number)
            self._end(approval_id, "failed", "device_blocked")
        except UsbGuardError:
            self.recover()

    # פקודת reject: דחיית בקשה ממתינה.
    def reject(self, identity: Identity, request_id: int) -> dict:
        self._require(identity, identity.approver, "reject")
        row = self.db.execute("SELECT * FROM requests WHERE id = ? AND state = 'pending'",
                              (request_id,)).fetchone()
        if row is None:
            raise Refused("no such pending request")
        self.db.execute("UPDATE requests SET state = 'rejected' WHERE id = ?", (request_id,))
        self.audit.record("request_rejected", uid=identity.uid, request=request_id,
                          device=row["device_number"])
        return {"request": request_id}

    # פקודת revoke: חסימה מיידית של התקן שאושר, לפני שפג הזמן.
    def revoke(self, identity: Identity, device_number: int) -> dict:
        self._require(identity, identity.approver, "revoke")
        self._require_active()
        found = [k for k, l in self.leases.items() if l.number == device_number]
        if not found:
            raise Refused("no active approval for this device")
        try:
            self._block(device_number)
        except UsbGuardError as error:
            self.audit.record("block_failed", uid=identity.uid, device=device_number,
                              result="error", detail=str(error))
            self.recover()
            raise Refused("block failed, recovery was started; see the log") from error
        self._end(found[0], "revoked", "approval_revoked", identity.uid)
        return {"device": device_number}

    # פקודת verify-log: בדיקה שיומן הביקורת לא נערך.
    def verify_log(self, identity: Identity) -> dict:
        self._require(identity, identity.approver, "verify-log")
        return self.audit.verify()

    # פקודת doctor: בדיקות תקינות שאפשר להריץ בלי root.
    def doctor(self, identity: Identity) -> dict:
        """Health checks an operator can run without root."""
        self._require(identity, identity.approver, "doctor")
        problems = self.preconditions()
        chain = self.audit.verify()
        try:
            running = bool(self.guard.instance_id())
        except UsbGuardError:
            running = False
        checks = [
            ("usbguard is running", running, ""),
            ("service state", self.state == ACTIVE, self.state),
            ("usbguard configuration", not problems, "; ".join(problems)),
            ("audit log chain", chain["ok"],
             f"{chain['checked']} events" if chain["ok"] else f"broken at id {chain['bad_id']}"),
        ]
        return {"checks": [{"name": n, "ok": ok, "detail": clean(d)} for n, ok, d in checks]}

    # פקודת log: אירועים אחרונים מהיומן, אפשר לסנן לפי משתמש.
    def log(self, identity: Identity, last: int = 50, uid: int | None = None) -> dict:
        self._require(identity, identity.approver, "log")
        return {"events": self.audit.read(last, uid)}
