"""Encryption of stored customer data.

AES-256-GCM with envelope keys:

- the operator supplies one master key in ``NULLTRACE_ENCRYPTION_KEY``;
- every workspace gets its own random data key, stored in the database
  wrapped (encrypted) by the master key;
- stored values are encrypted with their workspace's data key and bound to
  the record they belong to, so a value copied onto another record, or into
  another workspace, does not decrypt.

The master key is never written to the database, a log or a report. Without
it the encrypted values cannot be read, by NullTrace or by anyone holding a
copy of the database file.

This module holds no state; the database layer owns the wrapped keys.
"""

from __future__ import annotations

import base64
import binascii
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

#: Environment variable holding the master key.
MASTER_KEY_ENV = "NULLTRACE_ENCRYPTION_KEY"

#: Environment variable holding the previous master key during a rotation.
OLD_MASTER_KEY_ENV = "NULLTRACE_ENCRYPTION_KEY_OLD"

#: Marks a stored value as encrypted, with the format version.
PREFIX = "enc:v1:"

_KEY_BYTES = 32
_NONCE_BYTES = 12


class EncryptionError(Exception):
    """A value could not be encrypted or decrypted. Never carries key
    material or plaintext."""


def generate_key() -> str:
    """A new random 256-bit key in the text form the environment takes."""

    return base64.urlsafe_b64encode(os.urandom(_KEY_BYTES)).decode("ascii")


def parse_key(text: str, source: str = MASTER_KEY_ENV) -> bytes:
    try:
        key = base64.urlsafe_b64decode(text.strip().encode("ascii"))
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise EncryptionError(
            f"{source} is not a valid key. Generate one with "
            "'nulltrace encryption-key'."
        ) from exc

    if len(key) != _KEY_BYTES:
        raise EncryptionError(
            f"{source} must be a 256-bit key (44 characters of base64). "
            "Generate one with 'nulltrace encryption-key'."
        )
    return key


def key_from_env(name: str = MASTER_KEY_ENV) -> bytes | None:
    """The key in the named variable, or ``None`` when it is not set.

    A variable that is set but malformed is an error rather than "no
    encryption": a typing mistake must not silently store data in clear.
    """

    text = os.getenv(name, "").strip()
    return parse_key(text, name) if text else None


def is_encrypted(value: object) -> bool:
    return isinstance(value, str) and value.startswith(PREFIX)


def seal(key: bytes, plaintext: str, context: str) -> str:
    """Encrypt ``plaintext``; ``context`` names the record it belongs to."""

    nonce = os.urandom(_NONCE_BYTES)
    sealed = AESGCM(key).encrypt(
        nonce, plaintext.encode("utf-8"), context.encode("utf-8")
    )
    return PREFIX + base64.urlsafe_b64encode(nonce + sealed).decode("ascii")


def unseal(key: bytes, token: str, context: str) -> str:
    """Decrypt a value made by :func:`seal` for the same record."""

    if not is_encrypted(token):
        raise EncryptionError("Value is not encrypted.")

    try:
        raw = base64.urlsafe_b64decode(token[len(PREFIX) :].encode("ascii"))
        plaintext = AESGCM(key).decrypt(
            raw[:_NONCE_BYTES], raw[_NONCE_BYTES:], context.encode("utf-8")
        )
    except (InvalidTag, binascii.Error, ValueError) as exc:
        raise EncryptionError(
            "Stored data could not be decrypted: the encryption key is not "
            "the one it was encrypted with, or the data was altered."
        ) from exc
    return plaintext.decode("utf-8")


def _key_context(workspace_id: int) -> str:
    return f"nulltrace:data-key:{workspace_id}"


def new_wrapped_key(master: bytes, workspace_id: int) -> str:
    """A fresh data key for a workspace, wrapped by the master key."""

    data_key = base64.urlsafe_b64encode(os.urandom(_KEY_BYTES)).decode("ascii")
    return seal(master, data_key, _key_context(workspace_id))


def unwrap_key(master: bytes, wrapped: str, workspace_id: int) -> bytes:
    try:
        text = unseal(master, wrapped, _key_context(workspace_id))
    except EncryptionError as exc:
        raise EncryptionError(
            f"{MASTER_KEY_ENV} is not the key this database was encrypted "
            "with. Set the original key; to change keys use "
            "'nulltrace rotate-encryption-key'."
        ) from exc
    return base64.urlsafe_b64decode(text.encode("ascii"))


def rewrap_key(old: bytes, new: bytes, wrapped: str, workspace_id: int) -> str:
    """The same data key, wrapped by a new master key."""

    data_key = base64.urlsafe_b64encode(
        unwrap_key(old, wrapped, workspace_id)
    ).decode("ascii")
    return seal(new, data_key, _key_context(workspace_id))
