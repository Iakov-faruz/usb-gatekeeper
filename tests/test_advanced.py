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
