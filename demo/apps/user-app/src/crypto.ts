/**
 * Vault encryption in the browser, format version 2.
 *
 * The format is specified in docs/architecture/encryption-spec.md. All of it
 * happens here: the context store never sees plaintext, the password or a key.
 */

import type { Argon2id } from "./argon2";

const FORMAT_VERSION = 2;
const KEY_LENGTH = 32;
const IV_LENGTH = 12;
const AUTH_TAG_LENGTH = 16;
const SALT_LENGTH = 16;
const ARGON2_VERSION = 19;

/** The key a vault's header is stored under; never a scope. */
export const HEADER_KEY = ".vault/header";

// No entry is stored under a key with this prefix.
const RESERVED_PREFIX = ".vault/";

interface KdfSettings {
  memoryKiB: number;
  passes: number;
  lanes: number;
}

// The settings a new vault is created with.
const DEFAULT_KDF: KdfSettings = { memoryKiB: 65536, passes: 3, lanes: 4 };

// A header outside these bounds is refused before any derivation runs.
const KDF_BOUNDS: Record<keyof KdfSettings, readonly [number, number]> = {
  memoryKiB: [19456, 1048576],
  passes: [2, 10],
  lanes: [1, 16],
};

/** A vault object could not be read. */
export class VaultError extends Error {
  override name = "VaultError";
}

/** The object is in format version 1, which this version does not read. */
export class VaultOldFormatError extends VaultError {
  override name = "VaultOldFormatError";
}

/** The object is not in the vault format, or its settings are out of bounds. */
export class VaultFormatError extends VaultError {
  override name = "VaultFormatError";
}

/** The object did not decrypt: a wrong password or key, or damaged data. */
export class VaultOpenError extends VaultError {
  override name = "VaultOpenError";
}

interface Sealed {
  iv: Uint8Array<ArrayBuffer>;
  ciphertext: Uint8Array<ArrayBuffer>;
  authTag: Uint8Array<ArrayBuffer>;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

/** Bytes from a canonical base64 field, optionally of an exact length. */
function bytesOf(value: unknown, name: string, length?: number): Uint8Array<ArrayBuffer> {
  if (typeof value !== "string") {
    throw new VaultFormatError(`'${name}' is not base64`);
  }
  let bytes: Uint8Array<ArrayBuffer>;
  try {
    bytes = Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
  } catch {
    throw new VaultFormatError(`'${name}' is not base64`);
  }
  if (toBase64(bytes) !== value) {
    throw new VaultFormatError(`'${name}' is not base64`);
  }
  if (length !== undefined && bytes.length !== length) {
    throw new VaultFormatError(`'${name}' must be ${length} bytes`);
  }
  return bytes;
}

function sealedOf(value: Record<string, unknown>): Sealed {
  return {
    iv: bytesOf(value.iv, "iv", IV_LENGTH),
    ciphertext: bytesOf(value.ciphertext, "ciphertext"),
    authTag: bytesOf(value.authTag, "authTag", AUTH_TAG_LENGTH),
  };
}

async function seal(
  key: CryptoKey,
  plaintext: Uint8Array<ArrayBuffer>,
  aad: string,
): Promise<{ iv: string; ciphertext: string; authTag: string }> {
  const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: new TextEncoder().encode(aad) },
      key,
      plaintext,
    ),
  );
  // WebCrypto appends the tag to the ciphertext; the format keeps them apart.
  const tagStart = sealed.length - AUTH_TAG_LENGTH;
  return {
    iv: toBase64(iv),
    ciphertext: toBase64(sealed.subarray(0, tagStart)),
    authTag: toBase64(sealed.subarray(tagStart)),
  };
}

async function open(key: CryptoKey, sealed: Sealed, aad: string): Promise<Uint8Array | null> {
  const joined = new Uint8Array(sealed.ciphertext.length + AUTH_TAG_LENGTH);
  joined.set(sealed.ciphertext);
  joined.set(sealed.authTag, sealed.ciphertext.length);
  try {
    return new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: sealed.iv, additionalData: new TextEncoder().encode(aad) },
        key,
        joined,
      ),
    );
  } catch {
    return null;
  }
}

/**
 * `text` as UTF-8.
 *
 * @throws VaultFormatError when `text` is not well-formed Unicode, since encoding would replace part of it.
 */
function utf8(text: string, what: string): Uint8Array<ArrayBuffer> {
  try {
    encodeURIComponent(text);
  } catch {
    throw new VaultFormatError(`${what} is not well-formed Unicode`);
  }
  return new TextEncoder().encode(text);
}

/**
 * The associated data that binds an entry to `key`.
 *
 * @throws VaultFormatError when `key` is reserved for the vault, or is not well-formed Unicode.
 */
function entryAad(key: string): string {
  if (key.startsWith(RESERVED_PREFIX)) {
    throw new VaultFormatError("The entry's key is reserved for the vault");
  }
  utf8(key, "The entry's key");
  return `freehold/vault/2/entry:${key}`;
}

function requireEntryKey(entryKey: CryptoKey): void {
  const { name, length } = entryKey.algorithm as AesKeyAlgorithm;
  if (name !== "AES-GCM" || length !== KEY_LENGTH * 8) {
    throw new Error("The entry key must be an AES-256-GCM key");
  }
}

function aesKey(bytes: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", bytes, "AES-GCM", false, ["encrypt", "decrypt"]);
}

function headerAad(kdf: KdfSettings, salt: string): string {
  return `freehold/vault/2/header:argon2id:${ARGON2_VERSION}:${kdf.memoryKiB}:${kdf.passes}:${kdf.lanes}:${salt}`;
}

async function passwordKey(
  password: string,
  salt: Uint8Array,
  kdf: KdfSettings,
  argon2id: Argon2id,
): Promise<CryptoKey> {
  const bytes = await argon2id({
    password: utf8(password.normalize("NFC"), "The password"),
    salt,
    ...kdf,
  });
  if (bytes.length !== KEY_LENGTH) {
    throw new Error("Key derivation returned a key of the wrong length");
  }
  const key = await aesKey(new Uint8Array(bytes));
  bytes.fill(0);
  return key;
}

/** The vault's entry key, which the page can use but cannot read back. */
async function entryKeyOf(vaultKey: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  const root = await crypto.subtle.importKey("raw", vaultKey, "HKDF", false, ["deriveKey"]);
  vaultKey.fill(0);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info: new TextEncoder().encode("freehold/vault/2/entries"),
    },
    root,
    { name: "AES-GCM", length: KEY_LENGTH * 8 },
    false,
    ["encrypt", "decrypt"],
  );
}

/**
 * Create a vault under `password`: its serialized header, and its entry key.
 */
export async function createVault(
  password: string,
  argon2id: Argon2id,
): Promise<{ header: string; entryKey: CryptoKey }> {
  const saltBytes = crypto.getRandomValues(new Uint8Array(SALT_LENGTH));
  const salt = toBase64(saltBytes);
  const vaultKey = crypto.getRandomValues(new Uint8Array(KEY_LENGTH));
  const key = await passwordKey(password, saltBytes, DEFAULT_KDF, argon2id);
  const header = {
    v: FORMAT_VERSION,
    kdf: { name: "argon2id", version: ARGON2_VERSION, ...DEFAULT_KDF, salt },
    wrappedKey: await seal(key, vaultKey, headerAad(DEFAULT_KDF, salt)),
  };
  return { header: JSON.stringify(header), entryKey: await entryKeyOf(vaultKey) };
}

/**
 * Open a serialized vault header with `password` and return the vault's entry key.
 *
 * @throws VaultFormatError when it is not a header, or its settings are out of bounds.
 * @throws VaultOpenError when the password is wrong or the header is damaged.
 */
export async function openVault(
  serialized: string,
  password: string,
  argon2id: Argon2id,
): Promise<CryptoKey> {
  let header: unknown;
  try {
    header = JSON.parse(serialized);
  } catch {
    throw new VaultFormatError("The vault header is not JSON");
  }
  if (!isObject(header) || !isObject(header.kdf) || !isObject(header.wrappedKey)) {
    throw new VaultFormatError("The vault header is not in the vault format");
  }
  if (header.v !== FORMAT_VERSION) {
    throw new VaultFormatError("The vault header is in an unknown version");
  }
  const { kdf } = header;
  if (kdf.name !== "argon2id" || kdf.version !== ARGON2_VERSION) {
    throw new VaultFormatError("The vault header names an unknown derivation");
  }
  const settings = {} as KdfSettings;
  for (const name of Object.keys(KDF_BOUNDS) as (keyof KdfSettings)[]) {
    const value = kdf[name];
    const [lowest, highest] = KDF_BOUNDS[name];
    if (
      typeof value !== "number" ||
      !Number.isInteger(value) ||
      value < lowest ||
      value > highest
    ) {
      throw new VaultFormatError(
        `The vault header's '${name}' is outside ${lowest} to ${highest}`,
      );
    }
    settings[name] = value;
  }
  const salt = bytesOf(kdf.salt, "salt", SALT_LENGTH);
  const wrapped = sealedOf(header.wrappedKey);
  if (wrapped.ciphertext.length !== KEY_LENGTH) {
    throw new VaultFormatError(`'ciphertext' must be ${KEY_LENGTH} bytes`);
  }

  const key = await passwordKey(password, salt, settings, argon2id);
  const vaultKey = await open(key, wrapped, headerAad(settings, kdf.salt as string));
  if (vaultKey === null) {
    throw new VaultOpenError("Wrong password, or the vault header is damaged");
  }
  return entryKeyOf(new Uint8Array(vaultKey));
}

/**
 * Encrypt `plaintext` as the serialized entry stored under `key`.
 *
 * @throws VaultFormatError when `key` is reserved for the vault, or `key` or `plaintext` is not well-formed Unicode.
 */
export async function encryptEntry(
  plaintext: string,
  entryKey: CryptoKey,
  key: string,
): Promise<string> {
  requireEntryKey(entryKey);
  const sealed = await seal(entryKey, utf8(plaintext, "The entry's plaintext"), entryAad(key));
  return JSON.stringify({ v: FORMAT_VERSION, ...sealed });
}

/**
 * Decrypt the serialized entry that was read from under `key`.
 *
 * @throws VaultOldFormatError when the entry is in format version 1.
 * @throws VaultFormatError when it is not an entry, or `key` is reserved for the vault or is not well-formed Unicode.
 * @throws VaultOpenError when it is damaged, or was written under another vault key or entry key.
 */
export async function decryptEntry(
  serialized: string,
  entryKey: CryptoKey,
  key: string,
): Promise<string> {
  let entry: unknown;
  try {
    entry = JSON.parse(serialized);
  } catch {
    throw new VaultFormatError("The entry is not in the vault format");
  }
  if (!isObject(entry)) {
    throw new VaultFormatError("The entry is not in the vault format");
  }
  const versionOne = ["ciphertext", "iv", "authTag"].every(
    (name) => typeof entry[name] === "string",
  );
  if (entry.v === undefined && versionOne) {
    throw new VaultOldFormatError(
      "The entry is in vault format version 1, which is no longer read",
    );
  }
  if (entry.v !== FORMAT_VERSION) {
    throw new VaultFormatError("The entry is in an unknown version");
  }
  requireEntryKey(entryKey);
  const plaintext = await open(entryKey, sealedOf(entry), entryAad(key));
  if (plaintext === null) {
    throw new VaultOpenError(
      "The entry is damaged, or was not written under this vault and key",
    );
  }
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(plaintext);
  } catch {
    throw new VaultOpenError("The entry is damaged");
  }
}
