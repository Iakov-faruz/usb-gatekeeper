"""One JSON object per line in each direction, one command per connection."""

import json

from gatekeeper.auth import Identity
from gatekeeper.service import Gatekeeper, Refused

MAX_REQUEST_BYTES = 4096

# command -> {argument: (type, required)}
COMMANDS: dict[str, dict[str, tuple[type, bool]]] = {
    "list": {},
    "request": {"device": (int, True), "reason": (str, True)},
    "approve": {"request": (int, True), "minutes": (int, True),
                "accept_risk": (bool, False)},
    "verify-log": {},
    "doctor": {},
    "revoke": {"device": (int, True)},
    "reject": {"request": (int, True)},
    "log": {"last": (int, False), "user": (int, False)},
}


def parse(line: bytes) -> tuple[str, dict]:
    """Validate strictly. Identity is never read from the message."""
    try:
        message = json.loads(line.decode())
        command = message.pop("command")
        spec = COMMANDS[command]
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise Refused("bad request") from None
    if set(message) - set(spec):
        raise Refused("unknown argument")
    for name, (kind, required) in spec.items():
        if name not in message:
            if required:
                raise Refused(f"missing argument: {name}")
            continue
        value = message[name]
        if type(value) is not kind or (kind is int and not 0 <= value < 2**31):
            raise Refused(f"invalid argument: {name}")
    return command, message


def dispatch(gatekeeper: Gatekeeper, identity: Identity, line: bytes) -> dict:
    try:
        command, args = parse(line)
        if command == "list":
            result = gatekeeper.list(identity)
        elif command == "request":
            result = gatekeeper.request(identity, args["device"], args["reason"])
        elif command == "approve":
            result = gatekeeper.approve(identity, args["request"], args["minutes"],
                                        args.get("accept_risk", False))
        elif command == "verify-log":
            result = gatekeeper.verify_log(identity)
        elif command == "doctor":
            result = gatekeeper.doctor(identity)
        elif command == "reject":
            result = gatekeeper.reject(identity, args["request"])
        elif command == "revoke":
            result = gatekeeper.revoke(identity, args["device"])
        else:
            result = gatekeeper.log(identity, args.get("last", 50), args.get("user"))
    except Refused as error:
        return {"ok": False, "error": str(error)}
    return {"ok": True, "result": result}


def encode(message: dict) -> bytes:
    return json.dumps(message).encode() + b"\n"
