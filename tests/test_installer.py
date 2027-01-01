import pytest

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "packaging"))
import installer  # noqa: E402

HUB = 'allow id 1d6b:0002 name "xHCI" with-interface 09:00:00 with-connect-type ""'
KBD = 'allow id 627:1 name "kbd" with-interface 03:01:01'
STICK = 'allow id 46f4:1 name "stick" with-interface 08:06:50'
EVIL = 'allow id 1:1 name "03:01:01" with-interface { 03:01:01 08:06:50 }'


def test_essential_means_only_hub_and_input():
    assert installer.is_essential(HUB) and installer.is_essential(KBD)
    assert not installer.is_essential(STICK)
    assert not installer.is_essential(EVIL)
    assert not installer.is_essential('allow id 1:1 with-interface one-of { 08:06:50 }')
    assert not installer.is_essential("allow id 1:1")


def test_rejected_rules_are_dropped():
    assert installer.filter_rules([HUB, KBD, STICK], lambda r: False) == [HUB, KBD]
    assert installer.has_input_device([HUB, KBD])
    assert not installer.has_input_device([HUB, STICK])


def test_set_options_keeps_other_lines():
    text = "# comment\nIPCAllowedGroups=root plugdev\nAuditBackend=FileAudit\n"
    result = installer.set_options(text, {"IPCAllowedGroups": "root", "New": "1"})
    assert result == "# comment\nIPCAllowedGroups=root\nAuditBackend=FileAudit\nNew=1\n"


@pytest.mark.parametrize("release, ok", [
    ('ID=ubuntu\nVERSION_ID="24.04"\n', True),
    ('ID=kali\nVERSION_ID="2026.4"\n', True),
    ('ID=ubuntu\nVERSION_ID="22.04"\n', False),
    ('ID=debian\nVERSION_ID="24.04"\n', False),
])
def test_supported_systems(release, ok):
    assert installer.supported(release) is ok
