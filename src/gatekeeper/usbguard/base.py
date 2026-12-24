"""What the service needs from USBGuard. USBGuard remains the only enforcer."""

from typing import Protocol

from gatekeeper.device import Device


class UsbGuardError(Exception):
    """A USBGuard operation failed or could not be confirmed."""


class UsbGuard(Protocol):
    def list_devices(self) -> list[Device]: ...

    def allow(self, number: int) -> None:
        """Allow until the device is unplugged or the daemon restarts."""

    def block(self, number: int) -> None: ...

    def instance_id(self) -> str:
        """Changes every time the daemon is (re)started. Empty if not running."""

    def restart(self) -> None:
        """Restart the daemon, which re-applies only the permanent policy."""

    def permanent_allow_hashes(self) -> set[str]: ...
