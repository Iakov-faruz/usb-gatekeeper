import pytest

from conftest import ALICE, BOB, BOTH, NOBODY
from gatekeeper.service import Refused


def test_request_is_stored_and_visible(rig):
    stick = rig.guard.plug("h1")
    number = rig.gk.request(ALICE, stick, "work files")["request"]
    assert [r["id"] for r in rig.gk.list(ALICE)["requests"]] == [number]
    assert rig.target(stick) == "block"


@pytest.mark.parametrize("reason", ["", "ab", "x" * 201])
def test_reason_length(rig, reason):
    with pytest.raises(Refused):
        rig.gk.request(ALICE, rig.guard.plug("h1"), reason)


def test_duplicate_unknown_and_allowed_are_refused(rig):
    stick = rig.guard.plug("h1")
    rig.gk.request(ALICE, stick, "work files")
    for number in (stick, 999, rig.guard.plug("kbd", allowed=True)):
        with pytest.raises(Refused):
            rig.gk.request(ALICE, number, "work files")


def test_requester_sees_only_own_requests(rig):
    stick = rig.guard.plug("h1")
    rig.gk.request(ALICE, stick, "work files")
    rig.gk.request(BOTH, stick, "also mine")
    assert len(rig.gk.list(ALICE)["requests"]) == 1
    assert len(rig.gk.list(BOB)["requests"]) == 2


def test_no_role_means_nothing(rig):
    with pytest.raises(Refused):
        rig.gk.list(NOBODY)
    with pytest.raises(Refused):
        rig.gk.request(BOB, rig.guard.plug("h1"), "work files")
    assert "authorization_denied" in rig.events()


def test_pending_request_expires_and_disconnect_cancels(rig):
    first, second = rig.guard.plug("h1"), rig.guard.plug("h2")
    rig.gk.request(ALICE, first, "work files")
    rig.gk.request(ALICE, second, "work files")
    rig.guard.unplug(second)
    rig.clock.now += 3601
    rig.gk.tick()
    assert rig.gk.list(ALICE)["requests"] == []
    assert {"request_expired", "request_cancelled"} <= set(rig.events())
