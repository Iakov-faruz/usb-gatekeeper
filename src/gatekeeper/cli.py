# הפקודה gatekeeper: ממשק שורת הפקודה של המשתמש, ללא הרשאות מיוחדות.
# כל ההרשאות נבדקות בשירות; כאן רק שולחים ומציגים.

"""The unprivileged command line interface."""

import argparse
import csv
import html
import os
import subprocess
import sys
import time

from gatekeeper import __version__
from gatekeeper.audit import COLUMNS
from gatekeeper.client import ServiceUnavailable, call
from gatekeeper.safe_text import clean, csv_cell


# מגדירה את כל תתי-הפקודות והארגומנטים.
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gatekeeper", description="Temporary, approved access to USB devices.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("list", help="devices, pending requests and open approvals")
    request = sub.add_parser("request", help="ask for access to a blocked device")
    request.add_argument("device", type=int, metavar="DEVICE_ID")
    request.add_argument("--reason", required=True)
    approve = sub.add_parser("approve", help="approve someone else's request")
    approve.add_argument("request", type=int, metavar="REQUEST_ID")
    approve.add_argument("--minutes", type=int, required=True)
    approve.add_argument("--accept-risk", action="store_true",
                         help="approve a device that is also a keyboard or mouse")
    sub.add_parser("doctor", help="health checks (approvers)")
    sub.add_parser("verify-log", help="check the audit log was not edited (approvers)")
    reject = sub.add_parser("reject", help="turn down a pending request")
    reject.add_argument("request", type=int, metavar="REQUEST_ID")
    watch = sub.add_parser("watch", help="report new devices, requests and expiry")
    watch.add_argument("--interval", type=int, default=3)
    watch.add_argument("--notify", action="store_true", help="also show desktop popups")
    revoke = sub.add_parser("revoke", help="block an approved device now")
    revoke.add_argument("device", type=int, metavar="DEVICE_ID")
    log = sub.add_parser("log", help="audit events (approvers only)")
    log.add_argument("--last", type=int, default=50)
    log.add_argument("--user", type=int, metavar="UID")
    log.add_argument("--export", metavar="FILE.csv")
    return parser


# מדפיסה את תוצאת list: התקנים, בקשות ואישורים.
def print_list(result: dict) -> None:
    if result["warning"]:
        print(f"WARNING: {clean(result['warning'])}")
    for d in result["devices"]:
        print(f"{d['id']:>4}  {d['state']:<6} {clean(d['vid_pid']):<10} "
              f"{clean(d['name'])!r}  serial={clean(d['serial'])!r}  "
              f"if={clean(' '.join(d['interfaces']))}"
              + ("  !! also a keyboard/mouse" if d.get("keyboard_plus") else ""))
    for r in result["requests"]:
        print(f"request {r['id']}: uid {r['uid']} asks for device {r['device_number']} "
              f"({clean(r['device_name'])!r}): {clean(r['reason'])}")
    for a in result["approvals"]:
        print(f"approval: device {a['id']} (request {a['request']}), "
              f"{a['seconds_left']}s left")


# משווה בין שתי תוצאות list ומחזירה רק מה שחדש (בשביל watch).
def changes(before: dict, now: dict) -> list[str]:
    """What appeared between two `list` results, as lines for the user."""
    lines = []
    old = {d["id"] for d in before.get("devices", [])}
    lines += [f"new device {d['id']} ({clean(d['name'])!r}) is {d['state']}"
              for d in now["devices"] if d["id"] not in old]
    old = {r["id"] for r in before.get("requests", [])}
    lines += [f"request {r['id']} is waiting: {clean(r['reason'])}"
              for r in now["requests"] if r["id"] not in old]
    # התראה פעם אחת, כשנשארו 60 שניות או פחות
    old = {a["id"]: a["seconds_left"] for a in before.get("approvals", [])}
    lines += [f"device {a['id']} will be blocked in {a['seconds_left']}s"
              for a in now["approvals"]
              if a["seconds_left"] <= 60 < old.get(a["id"], 10**9)]
    if now["warning"] and now["warning"] != before.get("warning"):
        lines.append(f"WARNING: {clean(now['warning'])}")
    return lines


# חלונית התראה בשולחן העבודה, אם notify-send קיים.
def popup(line: str) -> None:
    """Desktop notification, if the session has notify-send."""
    try:
        subprocess.run(["notify-send", "--", "USB Gatekeeper", html.escape(line)],
                       timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        pass


# שואלת list בלולאה ומדפיסה שינויים, עד Ctrl+C.
def watch(interval: int, notify: bool = False) -> int:
    """Poll `list`; it needs no privileges beyond the ones `list` needs."""
    before: dict = {}
    try:
        while True:
            reply = call({"command": "list"})
            if not reply["ok"]:
                print(f"refused: {clean(reply['error'])}", file=sys.stderr)
                return 1
            for line in changes(before, reply["result"]):
                print(f"\a{time.strftime('%H:%M:%S')}  {line}", flush=True)
                if notify and before:  # no popups for what was already there
                    popup(line)
            before = reply["result"]
            time.sleep(max(1, interval))
    except KeyboardInterrupt:
        return 0


# מייצאת את היומן לקובץ CSV.
def export(events: list[dict], path: str) -> None:
    # 0600 and never overwrite or follow an existing path.
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(COLUMNS)
        for event in events:
            writer.writerow([csv_cell("" if event[c] is None else event[c])
                             for c in COLUMNS])


# נקודת הכניסה. קוד יציאה: 0 הצלחה, 1 סירוב או שגיאה, 3 השירות לא זמין.
def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    # watch מטופלת בנפרד כי היא רצה בלולאה
    if args.command == "watch":
        try:
            return watch(args.interval, args.notify)
        except ServiceUnavailable as error:
            print(clean(error), file=sys.stderr)
            return 3
    # בונים את ההודעה לשירות רק מהארגומנטים שניתנו
    message = {"command": args.command}
    if getattr(args, "accept_risk", False):
        message["accept_risk"] = True
    for name in ("device", "request", "reason", "minutes", "last", "user"):
        if getattr(args, name, None) is not None:
            message[name] = getattr(args, name)
    if getattr(args, "export", None):
        message["last"] = 500
    # שולחים, ואז מציגים את התשובה לפי סוג הפקודה
    try:
        reply = call(message)
        if not reply["ok"]:
            print(f"refused: {clean(reply['error'])}", file=sys.stderr)
            return 1
        result = reply["result"]
        if args.command == "list":
            print_list(result)
        elif args.command == "request":
            print(f"request {result['request']} is waiting for an approver")
        elif args.command == "approve":
            print(f"device {result['device']} allowed for {result['minutes']} minutes")
        elif args.command == "doctor":
            for check in result["checks"]:
                print(f"{'OK  ' if check['ok'] else 'FAIL'}  {check['name']}  {clean(check['detail'])}")
            return 0 if all(c["ok"] for c in result["checks"]) else 1
        elif args.command == "verify-log":
            if not result["ok"]:
                print(f"LOG WAS CHANGED at id {result['bad_id']}", file=sys.stderr)
                return 1
            print(f"log intact: {result['checked']} events, head {result['head']}")
        elif args.command == "reject":
            print(f"request {result['request']} rejected")
        elif args.command == "revoke":
            print(f"device {result['device']} blocked")
        elif args.export:
            export(result["events"], args.export)
            print(f"wrote {len(result['events'])} events to {clean(args.export)}")
        else:
            for event in result["events"]:
                print("  ".join(f"{c}={clean(event[c])}" for c in COLUMNS))
    except ServiceUnavailable as error:
        print(clean(error), file=sys.stderr)
        return 3
    except OSError as error:
        print(f"cannot write export: {clean(error)}", file=sys.stderr)
        return 1
    return 0
