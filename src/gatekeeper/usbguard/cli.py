"""USBGuard through its command line tools. No shell, always with a timeout."""

import subprocess
import time

from gatekeeper.device import Device, ParseError, parse_attributes, parse_devices
from gatekeeper.usbguard.base import UsbGuardError

TIMEOUT = 10
RESTART_TIMEOUT = 30
# Minimum age of a usbguard instance before we restart it.
# Seen on Kali with usbguard 1.1.4: recovery at boot restarted usbguard in the
# same second it started. It took the SIGTERM but did not exit, systemd killed
# it only after 90 seconds, and recovery failed with TimeoutExpired.
# Likely cause (inferred): a signal during initialisation is lost.
SETTLE_SECONDS = 5


class CliUsbGuard:
    def __init__(self, usbguard: str = "/usr/bin/usbguard",
                 systemctl: str = "/usr/bin/systemctl") -> None:
        self._usbguard = usbguard
        self._systemctl = systemctl

    def _run(self, argv: list[str], timeout: int = TIMEOUT) -> str:
        try:
            result = subprocess.run(
                argv, capture_output=True, text=True, errors="replace",
                timeout=timeout, env={"LC_ALL": "C.UTF-8"}, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise UsbGuardError(f"{argv[0]} {argv[1]}: {type(error).__name__}") from error
        if result.returncode != 0:
            message = result.stderr.strip()[:200]
            raise UsbGuardError(f"{argv[0]} {argv[1]}: exit {result.returncode}: {message}")
        return result.stdout

    def list_devices(self) -> list[Device]:
        try:
            return parse_devices(self._run([self._usbguard, "list-devices"]))
        except ParseError as error:
            raise UsbGuardError(str(error)) from error

    def allow(self, number: int) -> None:
        # Never pass -p: an approval must not reach the rules file.
        self._run([self._usbguard, "allow-device", str(int(number))])

    def block(self, number: int) -> None:
        self._run([self._usbguard, "block-device", str(int(number))])

    def instance_id(self) -> str:
        output = self._run([
            self._systemctl, "show", "usbguard.service",
            "--property=ActiveState", "--property=InvocationID",
        ])
        values = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
        if values.get("ActiveState") != "active":
            return ""
        return values.get("InvocationID", "")

    def _wait_until_settled(self) -> None:
        """Sleep until usbguard has been active for SETTLE_SECONDS.

        Returns at once when it is older, not running, or its age cannot be
        read. A usbguard this young was started just now, so waiting delays
        the restart by a few seconds at most.
        """
        try:
            started = int(self._run([
                self._systemctl, "show", "usbguard.service",
                "--property=ActiveEnterTimestampMonotonic", "--value",
            ]).strip())
        except (UsbGuardError, ValueError):
            return  # never a reason to skip the restart
        # systemd reports microseconds of CLOCK_MONOTONIC, as time.monotonic()
        # does, so setting the wall clock cannot change the result. 0 = never.
        age = time.monotonic() - started / 1_000_000
        if started and 0 <= age < SETTLE_SECONDS:
            time.sleep(SETTLE_SECONDS - age)

    def restart(self) -> None:
        self._wait_until_settled()
        # reset-failed also clears systemd's start-rate counter, so repeated
        # recoveries cannot leave the enforcer stopped.
        try:
            self._run([self._systemctl, "reset-failed", "usbguard.service"])
        except UsbGuardError:
            pass  # not loaded as failed; restart below reports real problems
        self._run([self._systemctl, "restart", "usbguard.service"], RESTART_TIMEOUT)

    def permanent_allow_hashes(self) -> set[str]:
        hashes: set[str] = set()
        for line in self._run([self._usbguard, "list-rules"]).splitlines():
            _, _, rule = line.partition(": ")
            if rule.startswith("allow "):
                hashes.update(parse_attributes(rule).get("hash", []))
        return hashes
