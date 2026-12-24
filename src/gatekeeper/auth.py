"""Who is on the other end of the socket, according to the kernel."""

import grp
import os
import pwd
import socket
import struct
from dataclasses import dataclass

# Not exported by the socket module; value from <asm-generic/socket.h>.
SO_PEERGROUPS = 59


@dataclass(frozen=True)
class Identity:
    uid: int
    requester: bool
    approver: bool


def peer_credentials(sock: socket.socket) -> tuple[int, int, set[int]]:
    """Return uid, primary gid and all groups of the peer *process*."""
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _, uid, gid = struct.unpack("3i", raw)
    # Python caps the buffer at 1024 bytes (256 groups). More raises OSError,
    # which the server treats as "not authorised".
    data = sock.getsockopt(socket.SOL_SOCKET, SO_PEERGROUPS, 1024)
    groups = set(struct.unpack(f"{len(data) // 4}I", data))
    groups.add(gid)
    return uid, gid, groups


def database_groups(uid: int) -> set[int]:
    """Groups the user database grants now. Empty if the user is gone."""
    try:
        user = pwd.getpwuid(uid)
        return set(os.getgrouplist(user.pw_name, user.pw_gid))
    except (KeyError, OSError):
        return set()


def resolve(uid: int, process_groups: set[int], current_groups: set[int],
            users_gid: int, approvers_gid: int) -> Identity:
    """A role needs the group on the process; the user database can only revoke."""
    effective = process_groups & current_groups
    allowed = uid != 0
    return Identity(uid, allowed and users_gid in effective,
                    allowed and approvers_gid in effective)


def identify(sock: socket.socket, users_group: str, approvers_group: str) -> Identity:
    uid, _, groups = peer_credentials(sock)
    return resolve(uid, groups, database_groups(uid),
                   grp.getgrnam(users_group).gr_gid,
                   grp.getgrnam(approvers_group).gr_gid)
