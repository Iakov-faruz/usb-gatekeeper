import pytest

from conftest import ALICE, BOB, Rig
from gatekeeper.cli import changes
from gatekeeper.service import Refused


def test_reject(rig):
    stick = rig.guard.plug("h1")
    request = rig.gk.request(ALICE, stick, "work files")["request"]
    with pytest.raises(Refused):
        rig.gk.reject(ALICE, request)
    rig.gk.reject(BOB, request)
    with pytest.raises(Refused):
        rig.gk.approve(BOB, request, 5)
    assert rig.target(stick) == "block"


def test_connections_are_logged(rig):
    rig.gk.tick()
    stick = rig.guard.plug("h1", name="stick")
    rig.gk.tick()
    rig.guard.unplug(stick)
    rig.gk.tick()
    assert {"device_connected", "device_disconnected"} <= set(rig.events())


def test_clock_jump_is_logged_and_does_not_extend_approval(rig):
    wall = [1000.0]
    rig.gk.offset = lambda: wall[0]
    rig.gk._offset = wall[0]
    stick = rig.guard.plug("h1")
    request = rig.gk.request(ALICE, stick, "work files")["request"]
    rig.gk.approve(BOB, request, 1)
    wall[0] -= 86400
    rig.clock.now += 61
    rig.gk.tick()
    assert rig.target(stick) == "block"
    assert "clock_changed" in rig.events()


def test_watch_reports_only_what_changed():
    empty = {"devices": [], "requests": [], "approvals": [], "warning": ""}
    later = empty | {"devices": [{"id": 9, "name": "x\x1b", "state": "block"}],
                     "approvals": [{"id": 9, "seconds_left": 45}]}
    lines = changes(empty, later)
    assert len(lines) == 2 and "\x1b" not in "".join(lines)
    assert changes(later, later) == []


def combo(rig):
    from dataclasses import replace
    number = rig.guard.plug("h1")
    rig.guard.devices[number] = replace(rig.guard.devices[number],
                                        interfaces=("08:06:50", "03:01:01"))
    return number


def test_keyboard_plus_storage_needs_explicit_acceptance(rig):
    number = combo(rig)
    request = rig.gk.request(ALICE, number, "work files")["request"]
    assert rig.gk.list(BOB)["devices"][0]["keyboard_plus"]
    with pytest.raises(Refused):
        rig.gk.approve(BOB, request, 5)
    assert rig.target(number) == "block"
    rig.gk.approve(BOB, request, 5, accept_risk=True)
    assert rig.target(number) == "allow"


def test_class_policy(rig):
    from dataclasses import replace
    rig.gk.config = replace(rig.gk.config, allowed_classes=("08",))
    with pytest.raises(Refused):
        rig.gk.request(ALICE, combo(rig), "work files")
    rig.gk.request(ALICE, rig.guard.plug("h2"), "work files")


@pytest.mark.parametrize("bad", ["08", ["8"], [8]])
def test_class_policy_is_validated(bad):
    from gatekeeper.config import Config
    with pytest.raises(ValueError):
        Config(allowed_classes=bad)


@pytest.mark.parametrize("damage", [
    "UPDATE audit_events SET detail = 'x' WHERE id = 2",
    "DELETE FROM audit_events WHERE id = 2",
])
def test_edited_log_is_detected(rig, damage):
    rig.gk.audit.record("one")
    assert rig.gk.verify_log(BOB)["ok"]
    rig.gk.db.execute(damage)
    assert not rig.gk.verify_log(BOB)["ok"]


def test_old_database_is_upgraded(tmp_path):
    import sqlite3
    from gatekeeper.db import open_database
    path = str(tmp_path / "g.db")
    old = sqlite3.connect(path)
    old.execute("CREATE TABLE audit_events (id INTEGER PRIMARY KEY AUTOINCREMENT, time_utc TEXT,"
                " event TEXT, uid INTEGER, device_number INTEGER, request_id INTEGER,"
                " result TEXT, detail TEXT)")
    old.execute("INSERT INTO audit_events (event) VALUES ('legacy')")
    old.commit()
    old.close()
    second = Rig(path)
    second.gk.audit.record("new")
    assert second.gk.audit.verify() == {"ok": True, "checked": 1, "bad_id": None,
                                        "head": second.gk.audit.verify()["head"]}


def test_doctor(rig):
    assert all(c["ok"] for c in rig.gk.doctor(BOB)["checks"])
    rig.problems.append("unsafe")
    assert not all(c["ok"] for c in rig.gk.doctor(BOB)["checks"])
    with pytest.raises(Refused):
        rig.gk.doctor(ALICE)


def test_popup_without_notify_send_is_silent(monkeypatch):
    from gatekeeper import cli

    def missing(*args, **kwargs):
        raise FileNotFoundError
    monkeypatch.setattr(cli.subprocess, "run", missing)
    cli.popup("new device")
