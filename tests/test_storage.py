import re
import sqlite3
from pathlib import Path

import pytest

from gatekeeper.audit import Audit
from gatekeeper.config import Config, ConfigError, load
from gatekeeper.db import open_database
from gatekeeper.safe_text import clean, csv_cell


@pytest.mark.parametrize("bad", [{"max_minutes": 0}, {"min_minutes": 90},
                                 {"max_reason": "10"}, {"poll_seconds": True},
                                 {"poll_seconds": 31}])
def test_config_is_validated(bad):
    with pytest.raises(ValueError):
        Config(**bad)


@pytest.mark.parametrize("text, message", [
    ("max_minute = 30", "unknown setting: max_minute"),
    ("max_minutes = ", "Invalid value"),
    ("max_minutes = 0", "must be positive"),
    ('max_minutes = "30"', "wrong type"),
])
def test_bad_config_file_is_reported(tmp_path, text, message):
    path = tmp_path / "config.toml"
    path.write_text(text + "\n")
    with pytest.raises(ConfigError, match=message):
        load(path)


def test_config_file_is_read(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text("max_minutes = 30\n")
    assert load(path).max_minutes == 30
    assert load(tmp_path / "missing.toml") == Config()


def test_poll_seconds_stays_well_below_the_watchdog():
    unit = (Path(__file__).parent.parent / "packaging" / "gatekeeper.service").read_text()
    watchdog = int(re.search(r"^WatchdogSec=(\d+)$", unit, re.M).group(1))
    assert Config(poll_seconds=30).poll_seconds * 3 <= watchdog


def test_escape_sequences_and_formulas_are_neutralised():
    assert "\x1b" not in clean("\x1b[2Jevil\u202e")
    assert csv_cell("=HYPERLINK(1)").startswith("'")


def test_one_pending_request_per_user_and_device(tmp_path):
    db, _ = open_database(str(tmp_path / "g.db"))
    insert = ("INSERT INTO requests (uid, device_number, device_hash, device_name, reason,"
              " state, created_utc, created_boot, boot_id) VALUES (1000,1,'h','n','r',"
              "'pending','t',0,'b')")
    db.execute(insert)
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(insert)


def test_corrupt_database_is_moved_aside(tmp_path):
    path = tmp_path / "g.db"
    path.write_bytes(b"this is not a database" * 100)
    db, moved = open_database(str(path))
    assert moved and (tmp_path / moved.split("/")[-1]).exists()
    assert db.execute("SELECT count(*) FROM requests").fetchone()[0] == 0


def test_database_is_private(tmp_path):
    open_database(str(tmp_path / "g.db"))
    assert (tmp_path / "g.db").stat().st_mode & 0o777 == 0o600


def test_audit_filter_and_limit():
    db, _ = open_database(":memory:")
    audit = Audit(db)
    audit.record("a", uid=1000)
    audit.record("b", uid=1001)
    audit.record("c", uid=1000)
    assert [e["event"] for e in audit.read(uid=1000)] == ["a", "c"]
    assert [e["event"] for e in audit.read(last=1)] == ["c"]
