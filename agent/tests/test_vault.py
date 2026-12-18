import copy
import json
import unicodedata
from pathlib import Path

import pytest

from freehold_agent.vault import (
    HEADER_KEY,
    VaultFormatError,
    VaultKeyError,
    VaultOldFormatError,
    create_header,
    decrypt_entry,
    derive_audit_key,
    derive_entry_key,
    encrypt_entry,
    open_header,
)

# The vectors every implementation of the format must reproduce.
VECTORS = json.loads(
    (Path(__file__).parents[2] / "docs/architecture/vault-test-vectors.json").read_text("utf-8")
)
HEADER = json.dumps(VECTORS["header"])
PASSWORD = VECTORS["password"]
ENTRY_KEY = bytes.fromhex(VECTORS["entryKey"])


def _altered(path: tuple[str, ...], value: object) -> str:
    """The vector header, serialized, with the field at ``path`` set to ``value``."""
    header = copy.deepcopy(VECTORS["header"])
    target = header
    for name in path[:-1]:
        target = target[name]
    target[path[-1]] = value
    return json.dumps(header)


def test_the_vector_header_opens_and_every_key_derives() -> None:
    vault_key = open_header(HEADER, PASSWORD)
    assert vault_key.hex() == VECTORS["vaultKey"]
    assert derive_entry_key(vault_key).hex() == VECTORS["entryKey"]
    assert derive_audit_key(vault_key).hex() == VECTORS["auditKey"]


def test_the_password_opens_the_header_in_another_unicode_form() -> None:
    composed = unicodedata.normalize("NFC", PASSWORD)
    assert composed != PASSWORD
    assert open_header(HEADER, composed).hex() == VECTORS["vaultKey"]


def test_every_vector_entry_decrypts() -> None:
    assert VECTORS["entries"]
    for vector in VECTORS["entries"]:
        serialized = json.dumps(vector["entry"])
        assert decrypt_entry(serialized, ENTRY_KEY, vector["key"]) == vector["plaintext"]


def test_the_header_key_is_never_a_scope() -> None:
    from freehold_agent.scope import is_scope

    assert HEADER_KEY == ".vault/header"
    assert not is_scope(HEADER_KEY)
    assert not is_scope(".vault")


def test_a_created_header_opens_with_its_password() -> None:
    header, vault_key = create_header("a password")
    assert len(vault_key) == 32
    assert open_header(header, "a password") == vault_key
    kdf = json.loads(header)["kdf"]
    assert (kdf["name"], kdf["version"]) == ("argon2id", 19)
    assert (kdf["memoryKiB"], kdf["passes"], kdf["lanes"]) == (65536, 3, 4)
    other, other_key = create_header("a password")
    assert other_key != vault_key
    assert json.loads(other)["kdf"]["salt"] != kdf["salt"]


def test_a_wrong_password_does_not_open_the_header() -> None:
    with pytest.raises(VaultKeyError, match="wrong password"):
        open_header(HEADER, "not the password")


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("kdf", "passes"), 4),
        (("kdf", "salt"), "AQEBAQEBAQEBAQEBAQEBAQ=="),
        (("wrappedKey", "authTag"), "AAAAAAAAAAAAAAAAAAAAAA=="),
    ],
)
def test_an_altered_header_does_not_open(path: tuple[str, ...], value: object) -> None:
    with pytest.raises(VaultKeyError):
        open_header(_altered(path, value), PASSWORD)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("memoryKiB", 4 * 1048576),
        ("memoryKiB", 1024),
        ("passes", 1),
        ("passes", 1000),
        ("lanes", 0),
        ("lanes", 2.5),
        ("lanes", True),
    ],
)
def test_settings_out_of_bounds_are_refused_before_any_work(
    name: str, value: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    import freehold_agent.vault as vault_module

    def never(*_args: object) -> bytes:
        raise AssertionError("the derivation ran")

    monkeypatch.setattr(vault_module, "_password_key", never)
    with pytest.raises(VaultFormatError, match="outside"):
        open_header(_altered(("kdf", name), value), PASSWORD)


@pytest.mark.parametrize(
    "serialized",
    [
        "not json",
        "[]",
        "{}",
        _altered(("v",), 3),
        _altered(("kdf", "name"), "pbkdf2"),
        _altered(("kdf", "salt"), "AAEC"),
        _altered(("wrappedKey", "iv"), "not base64!"),
        _altered(("wrappedKey", "ciphertext"), "AAEC"),
    ],
)
def test_a_malformed_header_is_refused(serialized: str) -> None:
    with pytest.raises(VaultFormatError):
        open_header(serialized, PASSWORD)


def test_an_entry_round_trips_under_its_key_with_a_fresh_nonce() -> None:
    sealed = encrypt_entry('{"a": 1} ☃', ENTRY_KEY, "personal/age")
    assert set(json.loads(sealed)) == {"v", "iv", "ciphertext", "authTag"}
    assert decrypt_entry(sealed, ENTRY_KEY, "personal/age") == '{"a": 1} ☃'
    assert json.loads(sealed)["iv"] != json.loads(encrypt_entry("x", ENTRY_KEY, "k"))["iv"]


def test_an_entry_does_not_open_under_another_key_name_or_vault_key() -> None:
    sealed = encrypt_entry("secret", ENTRY_KEY, "personal/age")
    with pytest.raises(VaultKeyError):
        decrypt_entry(sealed, ENTRY_KEY, "personal/name")
    with pytest.raises(VaultKeyError):
        decrypt_entry(sealed, derive_entry_key(b"\x01" * 32), "personal/age")
    with pytest.raises(VaultKeyError):
        decrypt_entry(sealed, bytes.fromhex(VECTORS["vaultKey"]), "personal/age")


def test_a_key_that_is_not_well_formed_unicode_is_refused() -> None:
    with pytest.raises(VaultFormatError, match="well-formed"):
        encrypt_entry("x", ENTRY_KEY, "personal/\ud800")
    sealed = encrypt_entry("x", ENTRY_KEY, "personal/a")
    with pytest.raises(VaultFormatError, match="well-formed"):
        decrypt_entry(sealed, ENTRY_KEY, "personal/\ud801")


@pytest.mark.parametrize("key", [".vault/header", ".vault/anything"])
def test_a_key_reserved_for_the_vault_is_refused(key: str) -> None:
    with pytest.raises(VaultFormatError, match="reserved"):
        encrypt_entry("x", ENTRY_KEY, key)
    sealed = encrypt_entry("x", ENTRY_KEY, "personal/a")
    with pytest.raises(VaultFormatError, match="reserved"):
        decrypt_entry(sealed, ENTRY_KEY, key)


def test_plaintext_and_a_password_that_are_not_well_formed_unicode_are_refused() -> None:
    with pytest.raises(VaultFormatError, match="well-formed"):
        encrypt_entry("a\ud800", ENTRY_KEY, "k")
    with pytest.raises(VaultFormatError, match="well-formed"):
        open_header(HEADER, "pass\udc00word")


def test_an_entry_key_of_the_wrong_length_is_refused() -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        encrypt_entry("x", ENTRY_KEY[:16], "k")
    sealed = encrypt_entry("x", ENTRY_KEY, "k")
    with pytest.raises(ValueError, match="32 bytes"):
        decrypt_entry(sealed, ENTRY_KEY[:16], "k")


def test_a_setting_written_as_an_integral_decimal_opens() -> None:
    spelled = HEADER.replace('"memoryKiB": 65536', '"memoryKiB": 65536.0')
    assert spelled != HEADER
    assert open_header(spelled, PASSWORD) == open_header(HEADER, PASSWORD)


def test_plaintext_is_read_back_exactly_with_a_leading_mark_kept() -> None:
    sealed = encrypt_entry("\ufeffabc", ENTRY_KEY, "k")
    assert decrypt_entry(sealed, ENTRY_KEY, "k") == "\ufeffabc"


def test_non_utf8_plaintext_does_not_open() -> None:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from freehold_agent.vault import _b64

    iv = b"\x00" * 12
    sealed = AESGCM(ENTRY_KEY).encrypt(iv, b"\xff\xfe", b"freehold/vault/2/entry:k")
    entry = json.dumps(
        {"v": 2, "iv": _b64(iv), "ciphertext": _b64(sealed[:-16]), "authTag": _b64(sealed[-16:])}
    )
    with pytest.raises(VaultKeyError):
        decrypt_entry(entry, ENTRY_KEY, "k")


@pytest.mark.parametrize(
    "serialized",
    [
        '{"ciphertext": "AAEC", "iv": "AAEC", "authTag": "AAEC"}',
        '{"ciphertext": "AAEC", "iv": "AAEC", "authTag": "AAEC", "salt": "AAEC"}',
    ],
)
def test_a_version_one_entry_is_named_as_the_old_format(serialized: str) -> None:
    with pytest.raises(VaultOldFormatError, match="format version 1"):
        decrypt_entry(serialized, ENTRY_KEY, "k")


@pytest.mark.parametrize(
    "serialized",
    [
        "not json",
        "[1, 2]",
        "{}",
        '{"v": 3}',
        '{"v": 2, "iv": 7}',
        '{"v": 2, "iv": "AA=="}',
        '{"ciphertext": "AAEC"}',
        '{"ciphertext": "AAEC", "iv": "AAEC"}',
    ],
)
def test_a_malformed_entry_is_refused(serialized: str) -> None:
    with pytest.raises(VaultFormatError) as refused:
        decrypt_entry(serialized, ENTRY_KEY, "k")
    assert not isinstance(refused.value, VaultOldFormatError)
