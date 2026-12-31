"""All limits and paths in one validated place."""

import tomllib
from dataclasses import dataclass, fields
from pathlib import Path

CONFIG_PATH = Path("/etc/gatekeeper/config.toml")
MAX_POLL_SECONDS = 30


class ConfigError(ValueError):
    """The configuration file cannot be used. The message says why."""


@dataclass(frozen=True)
class Config:
    min_minutes: int = 1
    max_minutes: int = 60
    min_reason: int = 3
    max_reason: int = 200
    pending_ttl_minutes: int = 60
    max_pending_per_user: int = 10
    poll_seconds: int = 2
    revert_manual_allow: bool = True
    database: str = "/var/lib/gatekeeper/gatekeeper.db"
    runtime_dir: str = "/run/gatekeeper"
    users_group: str = "gatekeeper-users"
    approvers_group: str = "gatekeeper-approvers"

    def __post_init__(self) -> None:
        for field in fields(self):
            value = getattr(self, field.name)
            if type(value) is not type(field.default):
                raise ValueError(f"{field.name}: wrong type")
            if type(value) is int and value < 1:
                raise ValueError(f"{field.name}: must be positive")
        if not self.min_minutes <= self.max_minutes <= 24 * 60:
            raise ValueError("approval minutes out of range")
        # Each poll also feeds the systemd watchdog (WatchdogSec=90), and
        # approvals expire only when we poll.
        if self.poll_seconds > MAX_POLL_SECONDS:
            raise ValueError(f"poll_seconds: must be at most {MAX_POLL_SECONDS}")
        if not self.min_reason <= self.max_reason <= 500:
            raise ValueError("reason length out of range")


def load(path: Path = CONFIG_PATH) -> Config:
    try:
        if not path.exists():
            return Config()
        with path.open("rb") as handle:
            values = tomllib.load(handle)
        unknown = sorted(set(values) - {field.name for field in fields(Config)})
        if unknown:
            raise ConfigError(f"unknown setting: {', '.join(unknown)}")
        return Config(**values)
    except ConfigError:
        raise
    except (OSError, ValueError) as error:  # unreadable, bad TOML or bad value
        raise ConfigError(str(error)) from error
