import subprocess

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
