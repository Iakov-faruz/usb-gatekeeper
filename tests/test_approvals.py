import pytest

from conftest import ALICE, BOB, BOTH
from gatekeeper.service import Refused


@pytest.fixture
def pending(rig):
    stick = rig.guard.plug("h1")
    return stick, rig.gk.request(ALICE, stick, "work files")["request"]


def test_approve_then_expire(rig, pending):
    stick, request = pending
    rig.gk.approve(BOB, request, 2)
    assert rig.target(stick) == "allow"
    rig.clock.now += 119
    rig.gk.tick()
    assert rig.target(stick) == "allow"
    rig.clock.now += 1
    rig.gk.tick()
    assert rig.target(stick) == "block"
    assert "approval_expired" in rig.events()


def test_self_approval_is_denied(rig):
    stick = rig.guard.plug("h1")
    request = rig.gk.request(BOTH, stick, "work files")["request"]
    with pytest.raises(Refused):
        rig.gk.approve(BOTH, request, 2)
    assert rig.target(stick) == "block"
    assert "self_approval_denied" in rig.events()


def test_requester_cannot_approve(rig, pending):
    with pytest.raises(Refused):
        rig.gk.approve(ALICE, pending[1], 2)


@pytest.mark.parametrize("minutes", [0, -1, 61])
def test_duration_limits(rig, pending, minutes):
    with pytest.raises(Refused):
        rig.gk.approve(BOB, pending[1], minutes)
    assert rig.target(pending[0]) == "block"


def test_cannot_approve_twice_or_after_unplug(rig, pending):
    stick, request = pending
    rig.gk.approve(BOB, request, 2)
    with pytest.raises(Refused):
        rig.gk.approve(BOB, request, 2)
    other = rig.guard.plug("h2")
    request = rig.gk.request(ALICE, other, "work files")["request"]
    rig.guard.unplug(other)
    with pytest.raises(Refused):
        rig.gk.approve(BOB, request, 2)


def test_allow_that_does_nothing_is_not_reported_as_success(rig, pending):
    rig.guard.ignore.add("allow")
    with pytest.raises(Refused):
        rig.gk.approve(BOB, pending[1], 2)
    assert rig.gk.leases == {}
    assert "allow_failed" in rig.events()


def test_revoke(rig, pending):
    stick, request = pending
    rig.gk.approve(BOB, request, 2)
    with pytest.raises(Refused):
        rig.gk.revoke(ALICE, stick)
    rig.gk.revoke(BOB, stick)
    assert rig.target(stick) == "block"


def test_unplug_ends_the_approval(rig, pending):
    stick, request = pending
    rig.gk.approve(BOB, request, 2)
    rig.guard.unplug(stick)
    rig.gk.tick()
    assert rig.gk.leases == {}
    assert "approval_ended" in rig.events()


def test_expiry_works_without_the_database(rig, pending):
    stick, request = pending
    rig.gk.approve(BOB, request, 2)
    rig.gk.db.execute("DROP TABLE audit_events")
    rig.gk.db.execute("PRAGMA query_only = ON")
    rig.gk.db.execute("PRAGMA foreign_keys = OFF")
    rig.clock.now += 121
    rig.gk._follow_leases({d.number: d for d in rig.guard.list_devices()})
    assert rig.target(stick) == "block"


def test_unsafe_configuration_refuses_new_approvals(rig, pending):
    rig.problems.append("plugdev can manage usbguard")
    with pytest.raises(Refused):
        rig.gk.approve(BOB, pending[1], 2)
    assert rig.target(pending[0]) == "block"


def test_shutdown_closes_open_approvals(rig, pending):
    stick, request = pending
    rig.gk.approve(BOB, request, 30)
    rig.gk.shutdown()
    assert rig.target(stick) == "block" and rig.gk.leases == {}
