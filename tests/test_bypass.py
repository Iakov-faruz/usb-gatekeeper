from dataclasses import replace

from conftest import ALICE, BOB


def manual_allow(rig, number):
    rig.gk.tick()  # seen blocked
    rig.guard.allow(number)  # somebody runs `usbguard allow-device`
    rig.gk.tick()


def test_manual_allow_is_reverted_and_logged(rig):
    stick = rig.guard.plug("h1")
    manual_allow(rig, stick)
    assert rig.target(stick) == "block"
    assert "manual_allow" in rig.events()


def test_permanent_rule_is_respected(rig):
    stick = rig.guard.plug("h1")
    rig.guard.permanent.add("h1")
    manual_allow(rig, stick)
    assert rig.target(stick) == "allow"


def test_keyboard_is_never_locked_out(rig):
    keyboard = rig.guard.plug("k")
    rig.guard.devices[keyboard] = replace(rig.guard.devices[keyboard],
                                          interfaces=("03:01:01",))
    manual_allow(rig, keyboard)
    assert rig.target(keyboard) == "allow"


def test_allowed_at_insertion_is_left_alone(rig):
    device = rig.guard.plug("h1", allowed=True)
    rig.gk.tick()
    assert rig.target(device) == "allow"


def test_approval_is_not_mistaken_for_bypass_and_reopen_is(rig):
    stick = rig.guard.plug("h1")
    request = rig.gk.request(ALICE, stick, "work files")["request"]
    rig.gk.tick()
    rig.gk.approve(BOB, request, 1)
    rig.gk.tick()
    assert rig.target(stick) == "allow"
    rig.clock.now += 61
    rig.gk.tick()
    assert rig.target(stick) == "block" and "manual_allow" not in rig.events()
    manual_allow(rig, stick)
    assert rig.target(stick) == "block"
