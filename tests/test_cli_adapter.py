import subprocess
import time

import pytest

from gatekeeper.usbguard.base import UsbGuardError
from gatekeeper.usbguard.cli import CliUsbGuard


@pytest.fixture
def recorded(monkeypatch):
    calls = []
    answer = {"stdout": "", "returncode": 0}

    def run(argv, **kwargs):
        assert "shell" not in kwargs and kwargs["timeout"]
        calls.append(argv)
        return subprocess.CompletedProcess(argv, answer["returncode"], answer["stdout"], "boom")

    monkeypatch.setattr(subprocess, "run", run)
    return calls, answer


def test_allow_is_never_permanent(recorded):
    calls, _ = recorded
    CliUsbGuard().allow(7)
    assert calls == [["/usr/bin/usbguard", "allow-device", "7"]]


def test_non_zero_exit_is_an_error(recorded):
    recorded[1]["returncode"] = 1
    with pytest.raises(UsbGuardError):
        CliUsbGuard().block(7)


def test_timeout_is_an_error(monkeypatch):
    def run(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, 10)

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(UsbGuardError):
        CliUsbGuard().list_devices()


def test_only_permanent_allow_rules_are_reported(recorded):
    recorded[1]["stdout"] = '1: allow id 1:2 hash "a"\n2: block id 1:2 hash "b"\n'
    assert CliUsbGuard().permanent_allow_hashes() == {"a"}


@pytest.mark.parametrize("started, expected", [
    ("99000000", [4.0]),   # up for 1 second: wait for the rest
    ("10000000", []),      # up for a long time
    ("0", []),             # never started
    ("", []),              # unknown
])
def test_restart_waits_for_a_usbguard_that_just_started(
        recorded, monkeypatch, started, expected):
    """The clock is fixed at 100 s; `started` is in microseconds."""
    calls, answer = recorded
    answer["stdout"] = started
    slept = []
    monkeypatch.setattr(time, "monotonic", lambda: 100.0)
    monkeypatch.setattr(time, "sleep", slept.append)
    CliUsbGuard().restart()
    assert slept == expected
    assert calls[-1] == ["/usr/bin/systemctl", "restart", "usbguard.service"]
