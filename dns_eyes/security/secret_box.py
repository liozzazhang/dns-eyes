"""AES-GCM SecretBox for at-rest encryption of probe password secrets.

The store keeps secrets encrypted with a process-wide *master key*.  Plaintext
never lands on disk and never leaves :class:`SecretBox` (callers receive bytes
only when they explicitly call :meth:`SecretBox.decrypt`).

Master key resolution (highest priority first):

1. Environment variable ``DNS_EYES_SECRETS_KEY`` — recommended for production
   (systemd ``LoadCredential=``, container/orchestrator secret injection).
2. File at the path passed to :func:`load_secret_box` (callers normally
   resolve this from the active config — by default the dns-eyes app uses
   ``<config_dir>/.secret/secrets.key`` next to ``ssh_profiles.yaml``).
   The file mode **must** be ``0600`` (or ``0400``) and owned by the process
   user; anything looser fails fast (fail-closed).

The key value is expected to be either:

* a base64-encoded 32-byte key (preferred), or
* a raw passphrase that we derive a 32-byte key from with HKDF-SHA256
  (constant salt; rotation requires re-encrypting all secrets).

Wire format of an encrypted blob:

    ``b"v1" || nonce(12) || ciphertext_with_tag``

Versioning is included so we can rotate algorithms in the future without
breaking existing rows.
"""

from __future__ import annotations

import base64
import binascii
import logging
import os
import secrets as _stdlib_secrets
import stat
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

log = logging.getLogger(__name__)


# ── Constants ─────────────────────────────────────────────────────────────────
_KEY_ENV = "DNS_EYES_SECRETS_KEY"
# Filename used inside the resolved ``<config_dir>/.secret/`` directory; the
# directory itself is selected by the caller (typically the FastAPI lifespan
# based on ``cfg.verification.ssh_profiles``).
_KEY_FILENAME = "secrets.key"
_VERSION = b"v1"
_NONCE_LEN = 12  # AES-GCM standard nonce length (96 bits)
_KEY_LEN = 32  # AES-256
# HKDF salt — fixed because we only derive *one* application key.  Rotating
# this would invalidate every existing ciphertext, so it is part of the
# storage contract, not a secret.
_HKDF_SALT = b"dns-eyes/secrets/v1"
_HKDF_INFO = b"dns-eyes probe password encryption"


class SecretBoxError(Exception):
    """Base class for secret-box failures."""


class SecretBoxUnavailable(SecretBoxError):
    """Raised when the master key has not been provisioned.

    Callers should treat this as fail-closed: secret CRUD endpoints return
    503 / show a banner.  Existing yaml-based secrets continue to work since
    they don't go through SecretBox.
    """


class SecretBoxDecryptError(SecretBoxError):
    """Raised when ciphertext fails authentication or has bad framing."""


# ── Master key loading ────────────────────────────────────────────────────────
def _decode_key_material(raw: str) -> bytes:
    """Best-effort decode of a key string into 32 raw bytes.

    Accepts either:
    * standard / urlsafe base64 of exactly 32 bytes (after stripping whitespace), or
    * any other string, which is treated as a passphrase and stretched with
      HKDF-SHA256 → 32 bytes.
    """
    s = raw.strip()
    # Try base64 first (both standard and urlsafe).
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(s + "=" * (-len(s) % 4))  # pad to 4-byte multiple
        except (binascii.Error, ValueError):
            continue
        if len(decoded) == _KEY_LEN:
            return decoded
    # Fall back to HKDF stretch.
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=_KEY_LEN,
        salt=_HKDF_SALT,
        info=_HKDF_INFO,
    )
    return hkdf.derive(s.encode("utf-8"))


def _load_key_from_env() -> bytes | None:
    raw = os.environ.get(_KEY_ENV)
    if not raw:
        return None
    log.info("SecretBox: loading master key from $%s", _KEY_ENV)
    return _decode_key_material(raw)


def _load_key_from_file(path: Path) -> bytes | None:
    """Load the master key from *path*. Returns None if missing.

    Enforces file mode ``0600`` (owner-only read/write) — anything looser
    fails closed because it suggests the key file may have been world-readable
    at some point, and we do not want to silently keep using it.
    """
    p = Path(path).expanduser()
    if not p.is_file():
        return None
    try:
        st = p.stat()
    except OSError as e:
        raise SecretBoxError(f"cannot stat secrets key file: {e}") from e
    mode = stat.S_IMODE(st.st_mode)
    # Permit only owner read/write (0600) or owner read (0400).
    if mode & 0o077:
        raise SecretBoxError(
            f"secrets key file {p} has insecure permissions {oct(mode)}; "
            f"expected 0600 (owner-only).  Run: chmod 600 {p}"
        )
    raw = p.read_text(encoding="utf-8").strip()
    if not raw:
        raise SecretBoxError(f"secrets key file {p} is empty")
    log.info("SecretBox: loading master key from %s", p)
    return _decode_key_material(raw)


# ── Public API ────────────────────────────────────────────────────────────────
@dataclass
class SecretBox:
    """AES-GCM encrypt/decrypt with a process-wide master key.

    Instances are cheap to create but should be reused — they do not cache any
    state beyond the key bytes.  Plaintext is treated as ``str`` for ergonomic
    reasons (probe passwords are always text); ciphertext is ``bytes``.
    """

    _key: bytes  # raw 32-byte AES key (never exposed)

    def encrypt(self, plaintext: str, *, aad: bytes = b"") -> bytes:
        """Encrypt *plaintext* with a fresh random nonce.

        ``aad`` (Additional Authenticated Data) is *not* encrypted but its
        integrity is verified at decrypt time; pass the secret name or row ID
        to bind a ciphertext to its row and prevent ciphertext-swap attacks.
        """
        if plaintext is None:
            raise ValueError("plaintext must not be None")
        if not isinstance(plaintext, str):
            raise TypeError("plaintext must be str")
        nonce = _stdlib_secrets.token_bytes(_NONCE_LEN)
        ct = AESGCM(self._key).encrypt(nonce, plaintext.encode("utf-8"), aad or None)
        return _VERSION + nonce + ct

    def decrypt(self, blob: bytes, *, aad: bytes = b"") -> str:
        if not isinstance(blob, (bytes, bytearray, memoryview)):
            raise TypeError("blob must be bytes-like")
        b = bytes(blob)
        if len(b) < len(_VERSION) + _NONCE_LEN + 16:  # tag is 16 bytes
            raise SecretBoxDecryptError("ciphertext too short")
        if b[: len(_VERSION)] != _VERSION:
            raise SecretBoxDecryptError(f"unsupported secret-box version: {b[:2]!r}")
        nonce = b[len(_VERSION) : len(_VERSION) + _NONCE_LEN]
        ct = b[len(_VERSION) + _NONCE_LEN :]
        try:
            pt = AESGCM(self._key).decrypt(nonce, ct, aad or None)
        except Exception as e:
            # Authentication failed — could be wrong key, tampering, or
            # mismatched aad.  Never leak details to the caller.
            raise SecretBoxDecryptError("authentication failed") from e
        return pt.decode("utf-8")


def default_key_file_for_config_dir(config_dir: Path) -> Path:
    """Return the canonical key-file path for *config_dir*.

    The dns-eyes convention is to keep the master key alongside
    ``ssh_profiles.yaml`` under a hidden ``.secret/`` subdirectory so it lives
    with — but never gets committed alongside — the rest of the config.
    """
    return Path(config_dir) / ".secret" / _KEY_FILENAME


def load_secret_box(*, key_file: Path | None = None) -> SecretBox:
    """Resolve the master key and return a ready :class:`SecretBox`.

    Parameters
    ----------
    key_file:
        Filesystem path to read the master key from when ``$DNS_EYES_SECRETS_KEY``
        is not set.  Callers should pass an explicit path (typically derived
        via :func:`default_key_file_for_config_dir` so the location follows
        the active ``ssh_profiles.yaml``).  If omitted, we only consider the
        environment variable.

    Raises :class:`SecretBoxUnavailable` when no source is configured — the
    caller should disable secret CRUD and surface a banner.
    """
    key = _load_key_from_env()
    if key is None and key_file is not None:
        key = _load_key_from_file(key_file)
    if key is None:
        hint_path = key_file if key_file is not None else "<config_dir>/.secret/secrets.key"
        raise SecretBoxUnavailable(
            f"no master key configured: set ${_KEY_ENV} or write a 32-byte base64 key to {hint_path} with mode 0600"
        )
    if len(key) != _KEY_LEN:
        # Belt-and-braces — _decode_key_material already returns 32 bytes.
        raise SecretBoxError("derived master key has unexpected length")
    return SecretBox(_key=key)
