"""All limits and paths in one validated place."""

import re
import tomllib
from dataclasses import dataclass, fields
from pathlib import Path

CONFIG_PATH = Path("/etc/gatekeeper/config.toml")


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
    # USB classes a user may request, e.g. ["08"] for storage only. Empty: any.
    allowed_classes: tuple = ()
    database: str = "/var/lib/gatekeeper/gatekeeper.db"
    runtime_dir: str = "/run/gatekeeper"
    users_group: str = "gatekeeper-users"
    approvers_group: str = "gatekeeper-approvers"

    def __post_init__(self) -> None:
        for field in fields(self):
            value = getattr(self, field.name)
            if field.name == "allowed_classes":
                if not isinstance(value, (list, tuple)) or not all(
                        isinstance(c, str) and re.fullmatch("[0-9a-f]{2}", c) for c in value):
                    raise ValueError('allowed_classes: use two hex digits, e.g. ["08"]')
                continue
            if type(value) is not type(field.default):
                raise ValueError(f"{field.name}: wrong type")
            if type(value) is int and value < 1:
                raise ValueError(f"{field.name}: must be positive")
        if not self.min_minutes <= self.max_minutes <= 24 * 60:
            raise ValueError("approval minutes out of range")
        if not self.min_reason <= self.max_reason <= 500:
            raise ValueError("reason length out of range")


def load(path: Path = CONFIG_PATH) -> Config:
    if not path.exists():
        return Config()
    with path.open("rb") as handle:
        return Config(**tomllib.load(handle))
