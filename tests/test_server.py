import os
import socket
import threading

import pytest

from conftest import ALICE, BOB, NOBODY
from gatekeeper import cli, client, protocol
from gatekeeper import server as server_module
from gatekeeper.config import ConfigError
from gatekeeper.preconditions import check_config
from gatekeeper.server import Server, listen


@pytest.mark.parametrize("line", [
    b"", b"nonsense", b"[]", b'"x"', b'{"command": "rm"}', b'{"command": "list", "uid": 0}',
    b'{"command": "approve", "request": "1", "minutes": 5}',
    b'{"command": "approve", "request": true, "minutes": 5}',
    b'{"command": "revoke", "device": -1}', b"[" * 4000,
])
def test_bad_messages_are_refused(rig, line):
    assert protocol.dispatch(rig.gk, BOB, line)["ok"] is False


@pytest.fixture
def running(rig, tmp_path):
    who = {"identity": ALICE}
    path = tmp_path / "s.sock"
    server = Server(rig.gk, listen(path), identify_peer=lambda *a: who["identity"])
    stop = threading.Event()

    def loop():
        # SQLite objects belong to the thread that created them.
        from gatekeeper.db import open_database
        rig.gk.db, _ = open_database(":memory:")
        rig.gk.audit._db = rig.gk.db
        while not stop.is_set():
            server.step(0.02)

    thread = threading.Thread(target=loop)
    thread.start()
    yield str(path), who, rig
    stop.set()
    thread.join()


def test_round_trip_and_roles(running):
    path, who, rig = running
    stick = rig.guard.plug("h1")
    reply = client.call({"command": "request", "device": stick, "reason": "files"}, path)
    assert reply["ok"]
    assert not client.call({"command": "approve", "request": 1, "minutes": 5}, path)["ok"]
    who["identity"] = BOB
    assert client.call({"command": "approve", "request": 1, "minutes": 5}, path)["ok"]
    who["identity"] = NOBODY
    assert client.call({"command": "list"}, path)["error"] == "permission denied"


def test_silent_client_does_not_block_others(running):
    path, _, _ = running
    with socket.socket(socket.AF_UNIX) as idle:
        idle.connect(path)
        assert client.call({"command": "list"}, path)["ok"]


def test_oversized_request_is_dropped(running):
    path, _, _ = running
    with pytest.raises(client.ServiceUnavailable):
        client.call({"command": "request", "device": 1, "reason": "x" * 10000}, path)


def test_cli_prints_list_and_exports(running, monkeypatch, capsys, tmp_path):
    path, who, rig = running
    rig.guard.plug("h1", name="\x1b[2Jevil")
    real = client.call
    monkeypatch.setattr(cli, "call", lambda message: real(message, path))
    assert cli.main(["list"]) == 0
    assert "\x1b" not in capsys.readouterr().out
    who["identity"] = BOB
    target = tmp_path / "log.csv"
    assert cli.main(["log", "--export", str(target)]) == 0
    assert target.read_text().startswith("time_utc,")
    assert cli.main(["log", "--export", str(target)]) == 1


def test_cli_without_service(monkeypatch):
    real = client.call
    monkeypatch.setattr(cli, "call", lambda m: real(m, "/nonexistent.sock"))
    assert cli.main(["list"]) == 3


def test_config_check():
    good = ("ImplicitPolicyTarget=block\nPresentDevicePolicy=apply-policy\n"
            "InsertedDevicePolicy=apply-policy\nIPCAllowedUsers=root\nIPCAllowedGroups=root\n")
    assert check_config(good, []) == []
    bad = good.replace("Groups=root", "Groups=root plugdev").replace(
        "PresentDevicePolicy=apply-policy", "PresentDevicePolicy=keep")
    assert len(check_config(bad, [":plugdev"])) == 3


def test_bad_config_stops_with_ex_config(monkeypatch, capsys):
    def broken():
        raise ConfigError("unknown setting: max_minute")

    monkeypatch.setattr(server_module.os, "geteuid", lambda: 0)
    monkeypatch.setattr(server_module.os, "umask", lambda mask: 0)
    monkeypatch.setattr(server_module, "load", broken)
    assert server_module.main() == os.EX_CONFIG
    assert "unknown setting: max_minute" in capsys.readouterr().err
