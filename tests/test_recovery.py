import pytest

from conftest import ALICE, BOB, Rig
from gatekeeper.service import ACTIVE, RECOVERY_FAILED, UNAVAILABLE, Refused


def approve_one(rig):
    stick = rig.guard.plug("h1")
    request = rig.gk.request(ALICE, stick, "work files")["request"]
    rig.gk.approve(BOB, request, 30)
    return stick


@pytest.mark.parametrize("damage", ["keep", "delete", "corrupt", "empty"])
def test_restart_of_service_closes_approvals_whatever_the_database(tmp_path, damage):
    path = tmp_path / "g.db"
    first = Rig(str(path))
    first.gk.recover()
    stick = approve_one(first)
    first.gk.db.close()
    if damage == "delete":
        path.unlink()
    elif damage == "corrupt":
        path.write_bytes(b"junk" * 4000)
    elif damage == "empty":
        path.write_bytes(b"")

    second = Rig(str(path), guard=first.guard)
    assert second.gk.recover()
    assert second.target(stick) == "block"
    assert second.gk.leases == {}


def test_failed_restart_refuses_requests(rig):
    stick = approve_one(rig)
    second = Rig(guard=rig.guard)
    rig.guard.fail.add("restart")
    assert not second.gk.recover()
    assert second.gk.state == RECOVERY_FAILED
    assert "still be open" in second.gk.list(ALICE)["warning"]
    with pytest.raises(Refused):
        second.gk.request(ALICE, stick, "work files")


def test_restart_that_leaves_device_open_is_a_failure(tmp_path):
    first = Rig(str(tmp_path / "g.db"))
    first.gk.recover()
    approve_one(first)
    first.guard.ignore.add("restart")
    second = Rig(str(tmp_path / "g.db"), guard=first.guard)
    assert not second.gk.recover()


def test_unsafe_preconditions_still_close_but_refuse(rig):
    stick = approve_one(rig)
    second = Rig(guard=rig.guard)
    second.problems.append("plugdev can manage usbguard")
    assert not second.gk.recover()
    assert second.target(stick) == "block"
    second.problems.clear()
    second.clock.now += 31
    second.gk.tick()
    assert second.gk.state == ACTIVE


def test_usbguard_stopped_then_back(rig):
    stick = approve_one(rig)
    rig.guard.running = False
    rig.gk.tick()
    assert rig.gk.state == UNAVAILABLE
    rig.clock.now += 3600
    rig.gk.tick()
    assert "expiry_not_enforced" in rig.events()
    with pytest.raises(Refused):
        rig.gk.request(ALICE, stick, "work files")
    rig.guard.running = True
    rig.gk.tick()
    assert rig.gk.state == ACTIVE and rig.target(stick) == "block"


def test_external_restart_of_usbguard_is_noticed(rig):
    approve_one(rig)
    rig.guard.restart()
    rig.gk.tick()
    assert rig.gk.leases == {} and rig.gk.state == ACTIVE


def test_failed_block_at_expiry_falls_back_to_restart(rig):
    stick = approve_one(rig)
    rig.guard.fail.add("block")
    rig.clock.now += 1801
    rig.gk.tick()
    assert rig.target(stick) == "block"


def test_retry_restarts_again_if_device_stayed_open(tmp_path):
    first = Rig(str(tmp_path / "g.db"))
    first.gk.recover()
    stick = approve_one(first)
    first.guard.ignore.add("restart")
    second = Rig(str(tmp_path / "g.db"), guard=first.guard)
    assert not second.gk.recover()
    second.guard.ignore.clear()
    second.clock.now += 31
    second.gk.tick()
    assert second.gk.state == ACTIVE and second.target(stick) == "block"
