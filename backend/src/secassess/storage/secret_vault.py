"""Encrypted backend-controlled secret vault backed by SQLAlchemy + Fernet.

Raw secrets are encrypted at rest with a master key loaded from SECASSESS_MASTER_KEY
(or generated ephemerally for local dev/tests). Secrets are strictly scoped by
``project_id``; cross-project resolution raises PermissionError. Only masked hints
are ever exposed through metadata reads.
"""

from __future__ import annotations

import base64
import hashlib
import os
from dataclasses import dataclass

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import select

from secassess.contracts.common import new_id, utcnow
from secassess.security.redaction import SecretRef

from .db import Database
from .orm import EncryptedSecretRow


def mask_secret(value: str) -> str:
    """Return a non-recoverable masked hint for UI display (never raw secret)."""
    stripped = value.strip()
    if len(stripped) <= 8:
        return "••••••••"
    prefix = stripped[:3] if stripped[:3].isalpha() or "-" in stripped[:4] else ""
    tail = stripped[-4:]
    return f"{prefix}••••{tail}" if prefix else f"••••{tail}"


def derive_fernet_key(secret: str) -> bytes:
    """Derive a valid 32-byte URL-safe base64 Fernet key from an arbitrary secret or key."""
    try:
        decoded = base64.urlsafe_b64decode(secret.encode("utf-8"))
        if len(decoded) == 32:
            return secret.encode("utf-8")
    except (ValueError, TypeError):
        # Not a raw Fernet key; fall through to deterministic SHA-256 key derivation.
        return base64.urlsafe_b64encode(hashlib.sha256(secret.encode("utf-8")).digest())
    digest = hashlib.sha256(secret.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


@dataclass(frozen=True)
class StoredSecretMeta:
    ref_id: str
    project_id: str
    label: str
    provider: str
    masked_hint: str


class DatabaseSecretVault:
    """Backend-controlled encrypted secret store with strict project isolation."""

    def __init__(self, db: Database, master_key: bytes | None = None) -> None:
        self._db = db
        if master_key is None:
            env_key = os.environ.get("SECASSESS_MASTER_KEY")
            key = derive_fernet_key(env_key) if env_key else Fernet.generate_key()
        else:
            key = master_key
        self._fernet = Fernet(key)

    @property
    def master_key_configured(self) -> bool:
        return bool(os.environ.get("SECASSESS_MASTER_KEY"))

    def put(
        self,
        *,
        project_id: str,
        label: str,
        provider: str,
        value: str,
        created_by: str,
        ref_id: str | None = None,
    ) -> StoredSecretMeta:
        if not value or not value.strip():
            raise ValueError("secret value must not be empty")
        ciphertext = self._fernet.encrypt(value.encode("utf-8")).decode("utf-8")
        hint = mask_secret(value)
        now = utcnow()
        target_id = ref_id or new_id("sec")
        with self._db.session() as sess:
            existing = sess.get(EncryptedSecretRow, target_id)
            if existing is not None:
                if existing.project_id != project_id:
                    raise PermissionError("secret belongs to a different project")
                existing.label = label
                existing.provider = provider
                existing.ciphertext = ciphertext
                existing.masked_hint = hint
                existing.updated_at = now
            else:
                sess.add(
                    EncryptedSecretRow(
                        ref_id=target_id,
                        project_id=project_id,
                        label=label,
                        provider=provider,
                        ciphertext=ciphertext,
                        masked_hint=hint,
                        created_by=created_by,
                        created_at=now,
                        updated_at=now,
                    )
                )
        return StoredSecretMeta(
            ref_id=target_id,
            project_id=project_id,
            label=label,
            provider=provider,
            masked_hint=hint,
        )

    def metadata(self, ref_id: str, *, project_id: str) -> StoredSecretMeta | None:
        with self._db.session() as sess:
            row = sess.execute(
                select(EncryptedSecretRow).where(
                    EncryptedSecretRow.ref_id == ref_id,
                    EncryptedSecretRow.project_id == project_id,
                )
            ).scalar_one_or_none()
            if row is None:
                return None
            return StoredSecretMeta(
                ref_id=row.ref_id,
                project_id=row.project_id,
                label=row.label,
                provider=row.provider,
                masked_hint=row.masked_hint,
            )

    def resolve(self, ref: SecretRef | str, *, project_id: str) -> str:
        ref_id = ref.ref_id if isinstance(ref, SecretRef) else ref
        if isinstance(ref, SecretRef) and ref.project_id != project_id:
            raise PermissionError("secret belongs to a different project")
        with self._db.session() as sess:
            row = sess.get(EncryptedSecretRow, ref_id)
            if row is None:
                raise KeyError("secret reference not found")
            if row.project_id != project_id:
                raise PermissionError("secret belongs to a different project")
            try:
                return self._fernet.decrypt(row.ciphertext.encode("utf-8")).decode("utf-8")
            except InvalidToken as exc:
                raise RuntimeError("secret decryption failed; verify SECASSESS_MASTER_KEY") from exc

    def delete(self, ref_id: str, *, project_id: str) -> bool:
        with self._db.session() as sess:
            row = sess.get(EncryptedSecretRow, ref_id)
            if row is None:
                return False
            if row.project_id != project_id:
                raise PermissionError("secret belongs to a different project")
            sess.delete(row)
            return True
