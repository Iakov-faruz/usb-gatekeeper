import pytest

from gatekeeper.auth import Identity
from gatekeeper.config import Config
from gatekeeper.db import open_database
from gatekeeper.service import Gatekeeper
from gatekeeper.usbguard.fake import FakeUsbGuard

ALICE = Identity(1000, requester=True, approver=False)
BOB = Identity(1001, requester=False, approver=True)
BOTH = Identity(1002, requester=True, approver=True)
NOBODY = Identity(1003, requester=False, approver=False)


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class Rig:
    def __init__(self, db_path=":memory:", guard=None):
        self.clock = Clock()
        self.guard = guard or FakeUsbGuard()
        self.problems: list[str] = []
        db, _ = open_database(db_path)
        self.gk = Gatekeeper(Config(), self.guard, db, boot_id="boot-1", clock=self.clock,
                             preconditions=lambda: self.problems, sleep=lambda s: None)

    def events(self):
        return [e["event"] for e in self.gk.audit.read(last=500)]

    def target(self, number):
        return self.guard.devices[number].target


@pytest.fixture
def rig():
    rig = Rig()
    assert rig.gk.recover()
    return rig
