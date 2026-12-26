from unittest.mock import Mock
from uuid import uuid4

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.events.normalize import keyed
from app.note_keys import NoteKey, NoteKeyUnavailable, decrypt, encrypt
from scripts.rotate_note_keys import rotate


@pytest.mark.parametrize("version", [True, 0, -1, 2**31, 1.0])
def test_key_versions_are_positive_database_integers(version):
    with pytest.raises(ValueError):
        NoteKey(version, bytes(32))


def test_secret_length_and_representation():
    with pytest.raises(ValueError):
        NoteKey(1, bytes(31))
    assert "private" not in repr(NoteKey(2, b"private!"*4))


def test_pre_migration_note_compatibility():
    secret = bytes(32)
    scope = (uuid4(), uuid4(), 4, uuid4(), 3)
    note = uuid4()
    legacy = AESGCM(bytes.fromhex(keyed(secret, "review-note-v1", "/".join(map(str, scope)))))
    nonce = bytes(12)
    sealed = nonce + legacy.encrypt(nonce, b"fixture", note.bytes)
    assert decrypt(NoteKey(1, secret).cipher(*scope), note, sealed) == b"fixture"
    with pytest.raises(InvalidTag):
        decrypt(NoteKey(2, secret).cipher(*scope), note, sealed)


def test_key_check_binds_tenant_version_and_material():
    tenant = uuid4()
    key = NoteKey(2, bytes(32))
    conn = Mock()
    row = conn.execute.return_value.fetchone
    row.return_value = None
    NoteKey(1, bytes(32)).check(conn, tenant)
    with pytest.raises(NoteKeyUnavailable):
        key.check(conn, tenant)
    row.return_value = (2, key.tag(tenant))
    key.check(conn, tenant)
    with pytest.raises(NoteKeyUnavailable):
        key.check(conn, uuid4())
    with pytest.raises(NoteKeyUnavailable):
        NoteKey(1, bytes(32)).check(conn, tenant)
    with pytest.raises(NoteKeyUnavailable):
        NoteKey(2, bytes([1])*32).check(conn, tenant)


def test_rotation_input_rejected_before_connection():
    factory = Mock()
    current = NoteKey(2, bytes(32))
    for target in (NoteKey(3, bytes(32)), NoteKey(1, bytes([1])*32), NoteKey(4, bytes([1])*32)):
        with pytest.raises(ValueError):
            rotate(factory, uuid4(), current, target)
    factory.assert_not_called()


def test_verified_reseal_preserves_bytes_and_rejects_corruption():
    scope = uuid4(), uuid4(), 1, uuid4(), 1
    note = uuid4()
    cipher = NoteKey(3, bytes(32)).cipher(*scope)
    data = encrypt(cipher, note, b"fixture")
    assert decrypt(cipher, note, data) == b"fixture"
    with pytest.raises(InvalidTag):
        decrypt(cipher, note, data[:-1] + bytes([data[-1] ^ 1]))
