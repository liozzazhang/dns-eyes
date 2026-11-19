"""Security primitives for dns-eyes (encrypted secret storage etc.)."""

from dns_eyes.security.secret_box import (
    SecretBox,
    SecretBoxError,
    SecretBoxUnavailable,
    default_key_file_for_config_dir,
    load_secret_box,
)
from dns_eyes.security.ssh_key import (
    InvalidPrivateKeyError,
    ephemeral_key_file,
    is_encrypted_private_key,
    looks_like_private_key,
    validate_private_key,
)

__all__ = [
    "SecretBox",
    "SecretBoxError",
    "SecretBoxUnavailable",
    "default_key_file_for_config_dir",
    "load_secret_box",
    "InvalidPrivateKeyError",
    "ephemeral_key_file",
    "is_encrypted_private_key",
    "looks_like_private_key",
    "validate_private_key",
]
