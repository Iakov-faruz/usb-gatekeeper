"""The unprivileged command line interface."""

import argparse
import csv
import os
import sys

from gatekeeper import __version__
from gatekeeper.audit import COLUMNS
from gatekeeper.client import ServiceUnavailable, call
from gatekeeper.safe_text import clean, csv_cell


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
    reject = sub.add_parser("reject", help="turn down a pending request")
    reject.add_argument("request", type=int, metavar="REQUEST_ID")
    revoke = sub.add_parser("revoke", help="block an approved device now")
    revoke.add_argument("device", type=int, metavar="DEVICE_ID")
    log = sub.add_parser("log", help="audit events (approvers only)")
    log.add_argument("--last", type=int, default=50)
    log.add_argument("--user", type=int, metavar="UID")
    log.add_argument("--export", metavar="FILE.csv")
    return parser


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


def export(events: list[dict], path: str) -> None:
    # 0600 and never overwrite or follow an existing path.
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(COLUMNS)
        for event in events:
            writer.writerow([csv_cell("" if event[c] is None else event[c])
                             for c in COLUMNS])


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    message = {"command": args.command}
    if getattr(args, "accept_risk", False):
        message["accept_risk"] = True
    for name in ("device", "request", "reason", "minutes", "last", "user"):
        if getattr(args, name, None) is not None:
            message[name] = getattr(args, name)
    if getattr(args, "export", None):
        message["last"] = 500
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
