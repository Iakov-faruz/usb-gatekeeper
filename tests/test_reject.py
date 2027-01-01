from dataclasses import replace

import pytest

from gatekeeper.service import Refused

from conftest import ALICE, BOB


def test_reject_a_pending_request(rig):
    number = rig.guard.plug("h1")
    request = rig.gk.request(ALICE, number, "work files")["request"]
    with pytest.raises(Refused):
        rig.gk.reject(ALICE, request)
    rig.gk.reject(BOB, request)
    assert rig.gk.list(BOB)["requests"] == []
    with pytest.raises(Refused):
        rig.gk.approve(BOB, request, 5)
    with pytest.raises(Refused):
        rig.gk.reject(BOB, request)
    assert rig.target(number) == "block"


def test_keyboard_plus_storage_needs_explicit_acceptance(rig):
    number = rig.guard.plug("h1")
    rig.guard.devices[number] = replace(rig.guard.devices[number],
                                        interfaces=("08:06:50", "03:01:01"))
    request = rig.gk.request(ALICE, number, "work files")["request"]
    assert rig.gk.list(BOB)["devices"][0]["keyboard_plus"]
    with pytest.raises(Refused):
        rig.gk.approve(BOB, request, 5)
    assert rig.target(number) == "block"
    rig.gk.approve(BOB, request, 5, accept_risk=True)
    assert rig.target(number) == "allow"
