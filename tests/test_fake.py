import pytest

from gatekeeper.usbguard.base import UsbGuardError
from gatekeeper.usbguard.fake import FakeUsbGuard


def test_restart_drops_temporary_allow_only():
    guard = FakeUsbGuard()
    guard.permanent.add("kbd")
    keyboard = guard.plug("kbd", allowed=True)
    stick = guard.plug("stick")
    guard.allow(stick)

    guard.restart()

    states = {d.number: d.target for d in guard.list_devices()}
    assert states == {keyboard: "allow", stick: "block"}


def test_stopped_daemon_fails():
    guard = FakeUsbGuard()
    guard.running = False
    with pytest.raises(UsbGuardError):
        guard.list_devices()
    assert guard.instance_id() == ""
