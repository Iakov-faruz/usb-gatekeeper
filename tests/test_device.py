from pathlib import Path

import pytest

from gatekeeper.device import ParseError, parse_device, parse_devices

FIXTURE = Path(__file__).parent / "fixtures" / "list-devices.txt"


def test_real_output_from_vm():
    devices = parse_devices(FIXTURE.read_text())
    storage = next(d for d in devices if d.serial == "STICK001")
    assert storage.vid_pid == "46f4:0001"
    assert storage.interfaces == ("08:06:50",)
    assert storage.hash
    assert storage.port


def test_several_interfaces():
    device = parse_device(
        '4: block id 1:2 hash "h" with-interface { 08:06:50 03:01:01 }'
    )
    assert device.interfaces == ("08:06:50", "03:01:01")


def test_hostile_name_cannot_inject_attributes():
    device = parse_device(
        r'4: block id 1:2 name "x\" hash \"fake" hash "real"'
    )
    assert device.hash == "real"


@pytest.mark.parametrize("line", ["garbage", "1: maybe id 1:2", '1: allow id 1:2'])
def test_unrecognised_lines_fail_loudly(line):
    with pytest.raises(ParseError):
        parse_device(line)
