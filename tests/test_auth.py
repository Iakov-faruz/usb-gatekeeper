import os
import socket

from gatekeeper.auth import peer_credentials, resolve

USERS, APPROVERS = 500, 501


def test_kernel_reports_our_own_identity():
    a, b = socket.socketpair(socket.AF_UNIX)
    uid, gid, groups = peer_credentials(a)
    assert (uid, gid) == (os.getuid(), os.getgid())
    assert set(os.getgroups()) | {gid} == groups


def test_roles_come_from_groups():
    identity = resolve(1000, {USERS}, {USERS, APPROVERS}, USERS, APPROVERS)
    assert identity.requester and not identity.approver


def test_removed_from_group_is_revoked_at_once():
    assert not resolve(1000, {APPROVERS}, set(), USERS, APPROVERS).approver


def test_database_alone_cannot_grant():
    assert not resolve(1000, set(), {APPROVERS}, USERS, APPROVERS).approver


def test_root_has_no_role():
    identity = resolve(0, {USERS, APPROVERS}, {USERS, APPROVERS}, USERS, APPROVERS)
    assert not identity.requester and not identity.approver
