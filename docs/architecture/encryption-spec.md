# Freehold Vault Encryption Specification

**Status:** Draft
**Format version:** 2
**Date:** 2026-12-18

## Overview

This document specifies how a Freehold vault is encrypted at rest. A vault is one end-user's set of entries in a context store. Any client in any language that follows this document can read and write a vault that another client created.

Format version 2 replaces version 1 and is not compatible with it. There is no migration from version 1: a version 2 client refuses a version 1 entry and says why.

## Design principles

1. **Client-side encryption.** All encryption and decryption happens on the client. The context store never sees plaintext, the password, or any key.
2. **One slow step per unlock.** The password is stretched once, when the vault is unlocked. Reading or writing an entry needs no further password work.
3. **A wrong password and a damaged vault are refused.** Every ciphertext is authenticated, and so are the settings it was produced under.
4. **Versioned.** Every stored object carries its format version, and the vault header carries the password-stretching settings, so both can change without guessing.

## Keys

A vault uses four keys. Each is 32 bytes.

| Key | Where it comes from | What it does |
|-----|---------------------|--------------|
| Password key | Argon2id over the password and the header's salt | Encrypts the vault key inside the header |
| Vault key | 32 random bytes, generated when the vault is created | The root of the vault's other keys; never used to encrypt entries directly |
| Entry key | HKDF from the vault key | Encrypts every entry |
| Audit key | HKDF from the vault key | Keys the request commitments in an agent's audit record |

Changing the password re-encrypts the vault key under a new password key. The vault key, and so every entry, stays as it is.

### Password key

The password key is derived with Argon2id as specified in [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106).

- **Password input:** the password, normalized to Unicode Normalization Form C (NFC), then encoded as UTF-8.
- **Salt:** 16 random bytes, generated when the vault is created and again whenever the password changes.
- **Version:** `0x13` (19).
- **Output length:** 32 bytes.
- **No secret value and no associated data.**

A writer uses these settings for a new vault. They are the second recommended option in RFC 9106, section 4.

| Setting | Value |
|---------|-------|
| Memory | 65536 KiB (64 MiB) |
| Passes | 3 |
| Lanes | 4 |

A reader takes the settings from the header, not from this table, so a later version of this document can raise them. Each setting is a JSON number with an integer value, and a reader treats `65536` and `65536.0` as the same setting. A reader refuses a header whose settings are not integers or fall outside these bounds, before doing any work:

| Setting | Lowest accepted | Highest accepted |
|---------|-----------------|------------------|
| Memory | 19456 KiB | 1048576 KiB (1 GiB) |
| Passes | 2 | 10 |
| Lanes | 1 | 16 |

The upper bounds stop a tampered header from making a client allocate memory or spend time without limit. The lower bounds are the minimum Argon2id settings in the [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).

### Vault key, entry key and audit key

The vault key is 32 bytes from a cryptographically secure random generator.

The entry key and the audit key are derived from the vault key with HKDF-SHA-256 ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)), with no salt, an output length of 32 bytes, and these `info` values as UTF-8:

| Key | `info` |
|-----|--------|
| Entry key | `freehold/vault/2/entries` |
| Audit key | `freehold/vault/2/audit` |

A client that is given a 32-byte key in place of a password treats that key as the vault key. Such a vault has no header.

## Encryption

All encryption is AES-256-GCM ([NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)).

- **Key size:** 256 bits (32 bytes)
- **Nonce size:** 96 bits (12 bytes), random, fresh for every encryption
- **Authentication tag size:** 128 bits (16 bytes)

Every encryption also authenticates a string of associated data, given below for the header and for entries. Decryption with different associated data fails.

## Encoding

- Binary values are **Base64**, standard alphabet, with padding. A reader refuses anything else.
- Plaintext is **UTF-8**.
- The header and each entry are **JSON** objects.

## Vault header

A vault that is opened with a password has one header. It holds the password-stretching settings and the vault key, encrypted under the password key.

```json
{
  "v": 2,
  "kdf": {
    "name": "argon2id",
    "version": 19,
    "memoryKiB": 65536,
    "passes": 3,
    "lanes": 4,
    "salt": "<base64, 16 bytes>"
  },
  "wrappedKey": {
    "iv": "<base64, 12 bytes>",
    "ciphertext": "<base64, 32 bytes>",
    "authTag": "<base64, 16 bytes>"
  }
}
```

| Field | Description |
|-------|-------------|
| `v` | Format version. Always `2`. |
| `kdf.name` | Always `argon2id`. |
| `kdf.version` | Argon2 version. Always `19`. |
| `kdf.memoryKiB`, `kdf.passes`, `kdf.lanes` | The Argon2id settings this header's password key was derived with. |
| `kdf.salt` | The Argon2id salt. |
| `wrappedKey` | The vault key, encrypted with AES-256-GCM under the password key. |

The associated data for `wrappedKey` is this string as UTF-8, built from the header's own fields, with the numbers in decimal and the salt exactly as it appears in the header:

```
freehold/vault/2/header:argon2id:<version>:<memoryKiB>:<passes>:<lanes>:<salt>
```

This binds the settings to the encrypted vault key. A header whose settings or salt were altered does not open.

### Where the header is stored

In a context store, the header is the entry under the key `.vault/header`. A key segment that starts with a dot is never a scope, so the header cannot collide with an end-user's data and is never returned by a read of a scope. Keys that begin with `.vault/` are reserved: a client refuses to encrypt or decrypt an entry under one, so a data write cannot replace the header.

A header that is lost or replaced makes every entry in the vault unreadable. A client therefore writes it conditionally:

- **Creating a vault:** the client first reads `.vault/header`. If there is none, it writes one with `If-None-Match: *`, so the write succeeds only if no header exists. If the store answers `412 Precondition Failed`, another client created the vault first: the client reads that header and opens it.
- **Changing the password:** the client writes the new header with `If-Match` carrying the version it read in quotes, such as `If-Match: "3"`, so the write succeeds only if the header has not changed since.

### Resetting a vault, and the store's epoch

An end-user who has lost the password resets the vault: every entry and the header are removed, and a new vault can be created. A client that opened the vault before the reset still holds the old vault key. If it could still write, it would leave entries the new vault cannot open and replace ones it can.

The store prevents this with an **epoch**: one value per end-user that names the store's contents since the last reset. A reset replaces the epoch with a value that has not been used before.

- **Reading the epoch.** Every answer about an end-user's store carries the epoch in the `X-Store-Epoch` response header, a refusal included. A client keeps the epoch from the answer that gave it the header it opened, or from the `404` that told it there is none.
- **Changing the store.** Every request that changes the store names that epoch in the `X-Store-Epoch` request header: a write, a delete, a reset and a sync update. The store answers `428 Precondition Required` when the header is missing and `412 Precondition Failed` when it is not the current epoch. An answer that names an epoch other than the client's own, to a read as well as to a change, means the vault was reset: the client must discard its keys and unlock again.
- **Resetting.** `DELETE /entries` removes every entry and the header and starts a new epoch, as one step.
- **Reserved keys.** The store refuses to delete a single entry under `.vault/`, with `403 Forbidden`. A header is removed only by a reset, so it never goes without the epoch changing.

A store's version for a key starts again at 1 when the key is written after a reset. The epoch covers this: a client that read a header before the reset names the old epoch, so its `If-Match` is never compared.

### Device sync

A sync update names the epoch like any other change. The store refuses, with `409 Conflict`, an update that would change or remove an entry under `.vault/` that it already holds, and applies none of that update. A device that has no header takes the store's header by sync before it creates a vault.

## Entries

An entry is one value, encrypted under the entry key.

```json
{
  "v": 2,
  "iv": "<base64, 12 bytes>",
  "ciphertext": "<base64>",
  "authTag": "<base64, 16 bytes>"
}
```

The associated data for an entry is this string as UTF-8, where `<key>` is the key the entry is stored under:

```
freehold/vault/2/entry:<key>
```

A key, a plaintext and a password must each be well-formed Unicode. A client refuses one that holds an unpaired surrogate, because encoding it as UTF-8 would replace part of it: two such keys can encode to the same bytes, and such a plaintext would not be read back as written.

The plaintext is read back exactly as written, including a leading U+FEFF. Plaintext that is not valid UTF-8 does not open.

This binds an entry to its key. A store that returns the entry for one key in answer to a read of another is detected, because the entry does not open.

An entry is not bound to its place in time. A store can return an older version of an entry, and the client cannot tell from the entry alone.

### In a context store

The client sends the serialized entry as a string:

```json
{
  "encrypted_data": "<JSON-serialized entry>"
}
```

The store keeps the string as it is, without parsing it.

## Operations

### Create a vault

```
Input:
  - password

Process:
  1. Generate a random 16-byte salt and a random 32-byte vault key.
  2. Derive the password key: Argon2id(NFC(password), salt, the writer's settings).
  3. Generate a random 12-byte nonce.
  4. Encrypt the vault key with AES-256-GCM under the password key,
     with the header's associated data.
  5. Store the header, on the condition that none exists.

Output:
  - the vault key, held in memory while the vault is unlocked
```

### Unlock a vault

```
Input:
  - password
  - header

Process:
  1. Check the header's shape, version and settings against this document.
  2. Derive the password key: Argon2id(NFC(password), salt, the header's settings).
  3. Decrypt wrappedKey with the header's associated data.
  4. Derive the entry key from the vault key.

Output:
  - the vault key
```

### Write and read an entry

```
Write:
  1. Generate a random 12-byte nonce.
  2. Encrypt the UTF-8 plaintext with AES-256-GCM under the entry key,
     with the associated data for the entry's key.

Read:
  1. Check the entry's shape and version.
  2. Decrypt with the entry key and the associated data for the key that was read.
```

## Errors

A client tells these conditions apart, because each needs a different response from the end-user.

| Condition | Meaning |
|-----------|---------|
| Old format | The object has the three fields of a format version 1 entry and no version. No password opens it with this client. |
| Malformed | The object is not in the vault format, or its settings are outside the accepted bounds. |
| Does not open | The header did not decrypt: the password is wrong, or the header is damaged. An entry did not decrypt: it is damaged, was written under another vault key, or belongs to another key. |

A wrong password and a damaged header cannot be told apart. Both make the same authentication check fail.

## Test vectors

`docs/architecture/vault-test-vectors.json` holds a password, a header, a vault key, the derived keys and entries. Every implementation's tests read that file and must reproduce each value.

## Security considerations

1. **Never reuse a nonce under one key.** Generate a fresh random nonce for every encryption. With random 96-bit nonces, NIST SP 800-38D limits one key to 2^32 encryptions. A vault that could approach that many entry writes needs a new vault key first.
2. **Use a cryptographically secure random generator** for the salt, the vault key and every nonce.
3. **Hold the vault key, not the password.** After unlock a client has no further use for the password and should not keep it.
4. **Clear keys from memory** when the vault is locked, as far as the language allows.
5. **Check before working.** Check lengths, the format version and the settings' bounds before deriving or decrypting anything.
6. **The password is still the weakest part.** Argon2id makes each guess expensive. It does not make a weak password strong.

## Future considerations

- **A second secret.** A device-held secret mixed into the password key, so that a copy of the header alone is not enough to guess passwords.
- **Hardware key storage.** Keeping the vault key in a secure enclave or TPM.
- **Rollback protection.** Detecting a store that returns an older version of an entry.
