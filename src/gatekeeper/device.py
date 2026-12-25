"""Parsing of `usbguard list-devices` output.

Everything inside a device line that is quoted comes from the device itself and
is therefore untrusted.
"""

import re
from dataclasses import dataclass

_HEAD = re.compile(r"^(\d+): (allow|block|reject) ")
# A token is a quoted string (with backslash escapes), a brace, or a bare word.
_TOKEN = re.compile(r'"((?:[^"\\]|\\.)*)"|([{}])|([^\s{}"]+)')
_KEYS = {
    "id", "serial", "name", "hash", "parent-hash", "via-port",
    "with-interface", "with-connect-type",
}


class ParseError(ValueError):
    """The output did not look like a USBGuard device list."""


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

    @property
    def classes(self) -> set[str]:
        return {i.split(":")[0] for i in self.interfaces}

    @property
    def keyboard_plus(self) -> bool:
        """Input device combined with something else: the classic BadUSB shape."""
        return "03" in self.classes and len(self.classes - {"09"}) > 1

    @property
    def allowed(self) -> bool:
        return self.target == "allow"


def parse_attributes(text: str) -> dict[str, list[str]]:
    """Split the attribute part of a device or rule line into key -> values."""
    result: dict[str, list[str]] = {}
    key = None
    in_braces = False
    for match in _TOKEN.finditer(text):
        quoted, brace, bare = match.groups()
        if brace:
            in_braces = brace == "{"
        elif bare is not None and not in_braces and bare in _KEYS:
            key = bare
            result[key] = []
        elif key is not None:
            result[key].append(quoted if quoted is not None else bare)
    return result


def parse_device(line: str) -> Device:
    head = _HEAD.match(line)
    if not head:
        raise ParseError(f"unrecognised device line: {line[:80]!r}")
    attrs = parse_attributes(line[head.end():])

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
    if not device.hash:
        raise ParseError(f"device {device.number} has no hash")
    return device


def parse_devices(output: str) -> list[Device]:
    return [parse_device(line) for line in output.splitlines() if line.strip()]
