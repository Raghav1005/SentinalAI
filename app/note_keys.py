"""Tenant-specific note key versions. No key material is stored in PostgreSQL."""
from dataclasses import dataclass, field
from hmac import compare_digest
from secrets import token_bytes
from uuid import UUID

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.events.normalize import keyed


class NoteKeyUnavailable(RuntimeError):
    def __init__(self):
        super().__init__("Note key unavailable")


@dataclass(frozen=True)
class NoteKey:
    version: int
    secret: bytes = field(repr=False)

    def __post_init__(self):
        if (type(self.version) is not int or not 1 <= self.version <= 2147483647
                or type(self.secret) is not bytes or len(self.secret) < 32):
            raise ValueError("Invalid note key")

    def tag(self, tenant):
        return keyed(self.secret, "note-key-identity", str(tenant))

    def check(self, conn, tenant):
        row = conn.execute("""SELECT version,key_tag FROM sentinel.note_key_history
            WHERE tenant_id=%s ORDER BY version DESC LIMIT 1""", (tenant,)).fetchone()
        if row is None and self.version == 1:
            return
        if not row or row[0] != self.version or not compare_digest(row[1], self.tag(tenant)):
            raise NoteKeyUnavailable()

    def cipher(self, tenant, actor, grant_version, run, revision):
        scope = f"{tenant}/{actor}/{grant_version}/{run}/{revision}"
        # Version one must continue to open ciphertext created before migration 014.
        return AESGCM(bytes.fromhex(keyed(self.secret, f"review-note-v{self.version}", scope)))


def encrypt(cipher, note_id: UUID, raw: bytes):
    nonce = token_bytes(12)
    return nonce + cipher.encrypt(nonce, raw, note_id.bytes)


def decrypt(cipher, note_id: UUID, sealed: bytes):
    return cipher.decrypt(sealed[:12], sealed[12:], note_id.bytes)
