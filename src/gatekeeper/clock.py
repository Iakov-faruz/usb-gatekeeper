"""Time for deadlines: CLOCK_BOOTTIME also advances while the machine sleeps."""

import time
from pathlib import Path


def boot_seconds() -> float:
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def wall_offset() -> float:
    """Wall clock minus boot clock. It only moves when someone sets the time."""
    return time.time() - boot_seconds()


def boot_id() -> str:
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
