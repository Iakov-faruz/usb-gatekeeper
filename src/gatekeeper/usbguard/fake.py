"""In-memory USBGuard for tests. It models the behaviour verified in the VM."""

from dataclasses import replace

from gatekeeper.device import Device
from gatekeeper.usbguard.base import UsbGuardError


class FakeUsbGuard:
    def __init__(self) -> None:
        self.devices: dict[int, Device] = {}
        self.permanent: set[str] = set()
        self.running = True
        self.starts = 1
        self.fail: set[str] = set()  # operations that raise
        self.ignore: set[str] = set()  # operations that "succeed" but do nothing
        self.calls: list[str] = []
        self._next = 10

    def plug(self, hash: str, name: str = "stick", allowed: bool = False) -> int:
        self._next += 1
        self.devices[self._next] = Device(
            number=self._next, target="allow" if allowed else "block",
            vid_pid="1234:5678", serial=hash, name=name, hash=hash,
            interfaces=("08:06:50",),
        )
        return self._next

    def unplug(self, number: int) -> None:
        del self.devices[number]

    def _check(self, operation: str) -> None:
        self.calls.append(operation)
        if not self.running or operation in self.fail:
            raise UsbGuardError(f"{operation} failed")

    def list_devices(self) -> list[Device]:
        self._check("list")
        return list(self.devices.values())

    def _set(self, operation: str, number: int, target: str) -> None:
        self._check(operation)
        if number not in self.devices:
            raise UsbGuardError("no such device")
        if operation not in self.ignore:
            self.devices[number] = replace(self.devices[number], target=target)

    def allow(self, number: int) -> None:
        self._set("allow", number, "allow")

    def block(self, number: int) -> None:
        self._set("block", number, "block")

    def instance_id(self) -> str:
        return f"run-{self.starts}" if self.running else ""

    def restart(self) -> None:
        self.calls.append("restart")
        if "restart" in self.fail:
            raise UsbGuardError("restart failed")
        self.running = True
        self.starts += 1
        if "restart" not in self.ignore:
            self.devices = {
                n: replace(d, target="allow" if d.hash in self.permanent else "block")
                for n, d in self.devices.items()
            }

    def permanent_allow_hashes(self) -> set[str]:
        self._check("rules")
        return set(self.permanent)
