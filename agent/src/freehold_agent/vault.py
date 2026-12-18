"""Client-side encryption of a context-store vault, format version 2.

The context store never sees plaintext or keys: whoever writes an entry
encrypts it first, and whoever reads it decrypts it. This module is the
Python implementation of the format in
``docs/architecture/encryption-spec.md``.

A vault has a header, stored under :data:`HEADER_KEY`, that holds the vault
key encrypted under a key stretched from the password with Argon2id. Entries
are AES-256-GCM under an entry key derived from the vault key, and each is
bound to the key it is stored under.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HEADER_KEY = ".vault/header"

# No entry is stored under a key with this prefix.
_RESERVED_PREFIX = ".vault/"
"""The key a vault's header is stored under; never a scope."""

FORMAT_VERSION = 2
KEY_LENGTH = 32
IV_LENGTH = 12
TAG_LENGTH = 16
SALT_LENGTH = 16
ARGON2_VERSION = 19

# The settings a new vault is created with.
DEFAULT_MEMORY_KIB = 65536
DEFAULT_PASSES = 3
DEFAULT_LANES = 4

# A header outside these bounds is refused before any derivation runs.
_KDF_BOUNDS = {
    "memoryKiB": (19456, 1048576),
    "passes": (2, 10),
    "lanes": (1, 16),
}


class VaultDecryptError(ValueError):
    """A vault object could not be read."""


class VaultFormatError(VaultDecryptError):
    """The object is not in the vault format, or its settings are out of bounds."""


class VaultOldFormatError(VaultFormatError):
    """The object is in format version 1, which this version does not read."""


class VaultKeyError(VaultDecryptError):
    """The object did not decrypt: a wrong password or key, or damaged data."""


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _bytes(value: object, name: str, length: int | None = None) -> bytes:
    """Bytes from a canonical base64 field, optionally of an exact length."""
    if not isinstance(value, str):
        raise VaultFormatError(f"'{name}' is not base64")
    try:
        data = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise VaultFormatError(f"'{name}' is not base64") from exc
    if _b64(data) != value:
        raise VaultFormatError(f"'{name}' is not base64")
    if length is not None and len(data) != length:
        raise VaultFormatError(f"'{name}' must be {length} bytes")
    return data


def _sealed(fields: dict[str, object]) -> tuple[bytes, bytes]:
    """The nonce, and the ciphertext with its tag appended, of a sealed object."""
    iv = _bytes(fields.get("iv"), "iv", IV_LENGTH)
    ciphertext = _bytes(fields.get("ciphertext"), "ciphertext")
    tag = _bytes(fields.get("authTag"), "authTag", TAG_LENGTH)
    return iv, ciphertext + tag


def _seal(key: bytes, plaintext: bytes, aad: bytes) -> dict[str, str]:
    iv = os.urandom(IV_LENGTH)
    sealed = AESGCM(key).encrypt(iv, plaintext, aad)
    return {
        "iv": _b64(iv),
        "ciphertext": _b64(sealed[:-TAG_LENGTH]),
        "authTag": _b64(sealed[-TAG_LENGTH:]),
    }


def _entry_aad(key: str) -> bytes:
    """The associated data that binds an entry to ``key``.

    Raises:
        VaultFormatError: ``key`` is reserved for the vault, or is not
            well-formed Unicode.
    """
    if key.startswith(_RESERVED_PREFIX):
        raise VaultFormatError("the entry's key is reserved for the vault")
    return _utf8(f"freehold/vault/2/entry:{key}", "the entry's key")


def _require_key(key: bytes) -> None:
    if len(key) != KEY_LENGTH:
        raise ValueError(f"key must be {KEY_LENGTH} bytes")


def _utf8(text: str, what: str) -> bytes:
    """``text`` as UTF-8.

    Raises:
        VaultFormatError: ``text`` is not well-formed Unicode.
    """
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise VaultFormatError(f"{what} is not well-formed Unicode") from exc


def _header_aad(memory_kib: int, passes: int, lanes: int, salt: str) -> bytes:
    aad = f"freehold/vault/2/header:argon2id:{ARGON2_VERSION}:{memory_kib}:{passes}:{lanes}:{salt}"
    return aad.encode("utf-8")


def _password_key(password: str, salt: bytes, memory_kib: int, passes: int, lanes: int) -> bytes:
    kdf = Argon2id(
        salt=salt, length=KEY_LENGTH, iterations=passes, lanes=lanes, memory_cost=memory_kib
    )
    return kdf.derive(_utf8(unicodedata.normalize("NFC", password), "the password"))


def _subkey(vault_key: bytes, info: bytes) -> bytes:
    _require_key(vault_key)
    return HKDF(algorithm=hashes.SHA256(), length=KEY_LENGTH, salt=None, info=info).derive(
        vault_key
    )


def derive_audit_key(vault_key: bytes) -> bytes:
    """The key an audit record's request commitments are made with."""
    return _subkey(vault_key, b"freehold/vault/2/audit")


def derive_entry_key(vault_key: bytes) -> bytes:
    """The key a vault's entries are encrypted under."""
    return _subkey(vault_key, b"freehold/vault/2/entries")


def create_header(password: str) -> tuple[str, bytes]:
    """Create a vault: the serialized header, and the new vault key it holds."""
    salt = _b64(os.urandom(SALT_LENGTH))
    vault_key = os.urandom(KEY_LENGTH)
    settings = (DEFAULT_MEMORY_KIB, DEFAULT_PASSES, DEFAULT_LANES)
    key = _password_key(password, base64.b64decode(salt), *settings)
    header = {
        "v": FORMAT_VERSION,
        "kdf": {
            "name": "argon2id",
            "version": ARGON2_VERSION,
            "memoryKiB": DEFAULT_MEMORY_KIB,
            "passes": DEFAULT_PASSES,
            "lanes": DEFAULT_LANES,
            "salt": salt,
        },
        "wrappedKey": _seal(key, vault_key, _header_aad(*settings, salt)),
    }
    return json.dumps(header), vault_key


def open_header(serialized: str, password: str) -> bytes:
    """Open a serialized vault header with ``password`` and return the vault key.

    Raises:
        VaultFormatError: It is not a header, or its settings are out of bounds.
        VaultKeyError: The password is wrong, or the header is damaged.
    """
    try:
        header = json.loads(serialized)
    except ValueError as exc:
        raise VaultFormatError("the vault header is not JSON") from exc
    kdf = header.get("kdf") if isinstance(header, dict) else None
    wrapped = header.get("wrappedKey") if isinstance(header, dict) else None
    if not isinstance(kdf, dict) or not isinstance(wrapped, dict):
        raise VaultFormatError("the vault header is not in the vault format")
    if header.get("v") != FORMAT_VERSION:
        raise VaultFormatError("the vault header is in an unknown version")
    if kdf.get("name") != "argon2id" or kdf.get("version") != ARGON2_VERSION:
        raise VaultFormatError("the vault header names an unknown derivation")
    settings: dict[str, int] = {}
    for name, (lowest, highest) in _KDF_BOUNDS.items():
        value = kdf.get(name)
        # JSON does not tell 65536.0 from 65536, so neither does this.
        if isinstance(value, float) and value.is_integer():
            value = int(value)
        # bool is an int in Python, and is not a setting.
        if type(value) is not int or not lowest <= value <= highest:
            raise VaultFormatError(f"the vault header's '{name}' is outside {lowest} to {highest}")
        settings[name] = value
    memory_kib, passes, lanes = settings["memoryKiB"], settings["passes"], settings["lanes"]
    salt = _bytes(kdf.get("salt"), "salt", SALT_LENGTH)
    iv, sealed = _sealed(wrapped)
    if len(sealed) != KEY_LENGTH + TAG_LENGTH:
        raise VaultFormatError(f"'ciphertext' must be {KEY_LENGTH} bytes")

    key = _password_key(password, salt, memory_kib, passes, lanes)
    aad = _header_aad(memory_kib, passes, lanes, kdf["salt"])
    try:
        return AESGCM(key).decrypt(iv, sealed, aad)
    except InvalidTag as exc:
        raise VaultKeyError("wrong password, or the vault header is damaged") from exc


def encrypt_entry(plaintext: str, entry_key: bytes, key: str) -> str:
    """Encrypt ``plaintext`` as the serialized entry stored under ``key``.

    Raises:
        VaultFormatError: ``key`` is reserved for the vault, or ``key`` or
            ``plaintext`` is not well-formed Unicode.
    """
    _require_key(entry_key)
    sealed = _seal(entry_key, _utf8(plaintext, "the entry's plaintext"), _entry_aad(key))
    return json.dumps({"v": FORMAT_VERSION, **sealed})


def decrypt_entry(serialized: str, entry_key: bytes, key: str) -> str:
    """Decrypt the serialized entry that was read from under ``key``.

    Raises:
        VaultOldFormatError: The entry is in format version 1.
        VaultFormatError: It is not an entry, or ``key`` is reserved for the
            vault or is not well-formed Unicode.
        VaultKeyError: It is damaged, or was written under another vault key
            or entry key.
    """
    try:
        fields = json.loads(serialized)
    except ValueError as exc:
        raise VaultFormatError("the entry is not in the vault format") from exc
    if not isinstance(fields, dict):
        raise VaultFormatError("the entry is not in the vault format")
    version_one = all(isinstance(fields.get(name), str) for name in ("ciphertext", "iv", "authTag"))
    if "v" not in fields and version_one:
        raise VaultOldFormatError("the entry is in vault format version 1, which is no longer read")
    if fields.get("v") != FORMAT_VERSION:
        raise VaultFormatError("the entry is in an unknown version")
    iv, sealed = _sealed(fields)
    aad = _entry_aad(key)
    _require_key(entry_key)
    try:
        return AESGCM(entry_key).decrypt(iv, sealed, aad).decode("utf-8")
    except (InvalidTag, ValueError) as exc:
        raise VaultKeyError(
            "the entry is damaged, or was not written under this vault and key"
        ) from exc
