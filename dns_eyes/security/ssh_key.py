"""Helpers for handling SSH **private keys** stored as encrypted secrets.

An SSH-key secret is a full PEM/OpenSSH private key blob that is encrypted at
rest by :class:`dns_eyes.security.SecretBox` (exactly like a password secret).
Unlike a password, SSH needs the key as a *file* on disk, so at connection time
we decrypt the key and materialise it into an **ephemeral** ``0600`` temp file
that is removed as soon as the ``ssh`` process exits.  Plaintext therefore never
persists on disk and is never bind-mounted into the container.

Two capabilities live here:

* :func:`validate_private_key` — cheap structural validation used by the API so
  operators get a clear error instead of a silent auth failure later.  We
  deliberately **reject passphrase-encrypted keys**: dns-eyes runs the key
  non-interactively (``BatchMode``), so an encrypted key with no way to supply
  the passphrase would always fail.  Store an unencrypted key (ideally a
  dedicated, least-privilege key) instead.
* :func:`ephemeral_key_file` — a context manager that writes the key to a
  ``0600`` temp file and guarantees cleanup.
"""

from __future__ import annotations

import contextlib
import os
import tempfile
from collections.abc import Iterator
from pathlib import Path

# PEM / OpenSSH private-key opening lines we accept.
_BEGIN_MARKERS = (
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN DSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----",
)

# Markers that indicate the key is protected by a passphrase.  For the classic
# PEM formats this is the ``Proc-Type: 4,ENCRYPTED`` / ``DEK-Info`` header; for
# PKCS#8 it is the ``ENCRYPTED PRIVATE KEY`` band.  OpenSSH-format encrypted
# keys are detected separately (their cipher name is embedded in the base64
# body) and are best-effort — the non-interactive auth attempt will fail
# clearly if one slips through.
_ENCRYPTED_MARKERS = (
    "-----BEGIN ENCRYPTED PRIVATE KEY-----",
    "Proc-Type: 4,ENCRYPTED",
    "DEK-Info:",
)


class InvalidPrivateKeyError(ValueError):
    """Raised when a supplied SSH-key secret is not a usable private key."""


def looks_like_private_key(text: str) -> bool:
    """Return ``True`` when *text* begins with a recognised private-key header."""
    stripped = (text or "").lstrip()
    return any(stripped.startswith(m) for m in _BEGIN_MARKERS)


def is_encrypted_private_key(text: str) -> bool:
    """Best-effort detection of a passphrase-protected private key.

    Covers classic PEM (``Proc-Type``/``DEK-Info``), PKCS#8
    (``ENCRYPTED PRIVATE KEY``) and OpenSSH-format keys whose header names a
    cipher other than ``none``.
    """
    if any(marker in text for marker in _ENCRYPTED_MARKERS):
        return True
    # OpenSSH format: after the header the first base64-decoded fields are
    # "openssh-key-v1\0" then the cipher name.  Rather than base64-decode here
    # (defensive: body may be wrapped), rely on the fact that an unencrypted
    # OpenSSH key always encodes the literal ``none`` cipher, whose base64 for
    # the surrounding bytes contains the recognisable token ``bm9uZQ`` ("none").
    if "-----BEGIN OPENSSH PRIVATE KEY-----" in text and "bm9uZQ" not in text:
        return True
    return False


def validate_private_key(text: str) -> str:
    """Validate and normalise an SSH private key blob.

    Returns the key text with a guaranteed trailing newline (``ssh`` rejects
    keys without one).  Raises :class:`InvalidPrivateKeyError` when the value
    is not a private key or is passphrase-encrypted.
    """
    if not text or not text.strip():
        raise InvalidPrivateKeyError("SSH key is empty")
    if not looks_like_private_key(text):
        raise InvalidPrivateKeyError(
            "value does not look like an SSH private key — expected a PEM/OpenSSH "
            "block beginning with '-----BEGIN ... PRIVATE KEY-----'"
        )
    if is_encrypted_private_key(text):
        raise InvalidPrivateKeyError(
            "passphrase-protected keys are not supported: dns-eyes uses the key "
            "non-interactively (BatchMode). Store an unencrypted, least-privilege "
            "key (e.g. `ssh-keygen -p -N '' -f <key>` to strip the passphrase)."
        )
    # SSH is strict about a trailing newline on the key file.
    return text if text.endswith("\n") else text + "\n"


@contextlib.contextmanager
def ephemeral_key_file(text: str, *, prefix: str = "dns-eyes-key-") -> Iterator[Path]:
    """Write *text* to a ``0600`` temp file for the duration of the ``with`` block.

    The file is created with owner-only permissions and unconditionally removed
    on exit (even on error), so the decrypted private key never persists.
    """
    normalised = text if text.endswith("\n") else text + "\n"
    fd, name = tempfile.mkstemp(prefix=prefix, suffix=".key")
    path = Path(name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(normalised)
        yield path
    finally:
        with contextlib.suppress(OSError):
            path.unlink()
