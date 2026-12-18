/**
 * Vault encryption, format version 2.
 *
 * The format is specified in docs/architecture/encryption-spec.md.
 */

import {
  argon2,
  createCipheriv,
  createDecipheriv,
  hkdfSync,
  randomBytes,
} from "node:crypto"
import { promisify } from "node:util"

const argon2Async = promisify(argon2)

const FORMAT_VERSION = 2
const KEY_LENGTH = 32
const IV_LENGTH = 12
const AUTH_TAG_LENGTH = 16
const SALT_LENGTH = 16
const ARGON2_VERSION = 19

/** The key a vault's header is stored under; never a scope. */
export const HEADER_KEY = ".vault/header"

// No entry is stored under a key with this prefix.
const RESERVED_PREFIX = ".vault/"

/** The Argon2id settings a header's password key was derived with. */
export interface KdfSettings {
  memoryKiB: number
  passes: number
  lanes: number
}

/** The settings a new vault is created with. */
export const DEFAULT_KDF: Readonly<KdfSettings> = {
  memoryKiB: 65536,
  passes: 3,
  lanes: 4,
}

// A header outside these bounds is refused before any derivation runs.
const KDF_BOUNDS: Record<keyof KdfSettings, readonly [number, number]> = {
  memoryKiB: [19456, 1048576],
  passes: [2, 10],
  lanes: [1, 16],
}

/** One value encrypted with AES-256-GCM; every field but `v` is base64. */
export interface EncryptedEntry {
  v: 2
  iv: string
  ciphertext: string
  authTag: string
}

/** A vault object could not be read. */
export class VaultError extends Error {
  override name = "VaultError"
}

/** The object is in format version 1, which this version does not read. */
export class VaultOldFormatError extends VaultError {
  override name = "VaultOldFormatError"
}

/** The object is not in the vault format, or its settings are out of bounds. */
export class VaultFormatError extends VaultError {
  override name = "VaultFormatError"
}

/** The object did not decrypt: a wrong password or key, or damaged data. */
export class VaultOpenError extends VaultError {
  override name = "VaultOpenError"
}

interface Sealed {
  iv: Buffer
  ciphertext: Buffer
  authTag: Buffer
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

/** Bytes from a canonical base64 field, optionally of an exact length. */
function bytesOf(value: unknown, name: string, length?: number): Buffer {
  if (typeof value !== "string") {
    throw new VaultFormatError(`'${name}' is not base64`)
  }
  const bytes = Buffer.from(value, "base64")
  if (bytes.toString("base64") !== value) {
    throw new VaultFormatError(`'${name}' is not base64`)
  }
  if (length !== undefined && bytes.length !== length) {
    throw new VaultFormatError(`'${name}' must be ${length} bytes`)
  }
  return bytes
}

function sealedOf(value: Record<string, unknown>): Sealed {
  return {
    iv: bytesOf(value.iv, "iv", IV_LENGTH),
    ciphertext: bytesOf(value.ciphertext, "ciphertext"),
    authTag: bytesOf(value.authTag, "authTag", AUTH_TAG_LENGTH),
  }
}

function seal(key: Buffer, plaintext: Buffer, aad: string): Sealed {
  const iv = randomBytes(IV_LENGTH)
  const cipher = createCipheriv("aes-256-gcm", key, iv, {
    authTagLength: AUTH_TAG_LENGTH,
  })
  cipher.setAAD(Buffer.from(aad, "utf8"))
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
  return { iv, ciphertext, authTag: cipher.getAuthTag() }
}

function open(key: Buffer, sealed: Sealed, aad: string): Buffer | null {
  const decipher = createDecipheriv("aes-256-gcm", key, sealed.iv, {
    authTagLength: AUTH_TAG_LENGTH,
  })
  decipher.setAAD(Buffer.from(aad, "utf8"))
  decipher.setAuthTag(sealed.authTag)
  try {
    return Buffer.concat([decipher.update(sealed.ciphertext), decipher.final()])
  } catch {
    return null
  }
}

/** The Argon2id settings of `kdf`, once each is an integer within bounds. */
function checkedSettings(kdf: Record<string, unknown>): KdfSettings {
  const settings = {} as KdfSettings
  for (const name of Object.keys(KDF_BOUNDS) as (keyof KdfSettings)[]) {
    const value = kdf[name]
    const [lowest, highest] = KDF_BOUNDS[name]
    if (
      typeof value !== "number" ||
      !Number.isInteger(value) ||
      value < lowest ||
      value > highest
    ) {
      throw new VaultFormatError(
        `The vault header's '${name}' is outside ${lowest} to ${highest}`,
      )
    }
    settings[name] = value
  }
  return settings
}

/**
 * `text` as UTF-8.
 *
 * @throws VaultFormatError when `text` is not well-formed Unicode, since encoding would replace part of it.
 */
function utf8(text: string, what: string): Buffer {
  try {
    encodeURIComponent(text)
  } catch {
    throw new VaultFormatError(`${what} is not well-formed Unicode`)
  }
  return Buffer.from(text, "utf8")
}

/**
 * The associated data that binds an entry to `key`.
 *
 * @throws VaultFormatError when `key` is reserved for the vault, or is not well-formed Unicode.
 */
function entryAad(key: string): string {
  if (key.startsWith(RESERVED_PREFIX)) {
    throw new VaultFormatError("The entry's key is reserved for the vault")
  }
  utf8(key, "The entry's key")
  return `freehold/vault/2/entry:${key}`
}

function requireKey(key: Buffer): void {
  if (key.length !== KEY_LENGTH) {
    throw new Error(`Key must be ${KEY_LENGTH} bytes (got ${key.length})`)
  }
}

function headerAad(kdf: KdfSettings, salt: string): string {
  return `freehold/vault/2/header:argon2id:${ARGON2_VERSION}:${kdf.memoryKiB}:${kdf.passes}:${kdf.lanes}:${salt}`
}

async function passwordKey(
  password: string,
  salt: Buffer,
  kdf: KdfSettings,
): Promise<Buffer> {
  return argon2Async("argon2id", {
    message: utf8(password.normalize("NFC"), "The password"),
    nonce: salt,
    parallelism: kdf.lanes,
    tagLength: KEY_LENGTH,
    memory: kdf.memoryKiB,
    passes: kdf.passes,
  })
}

function subkey(vaultKey: Buffer, info: string): Buffer {
  requireKey(vaultKey)
  return Buffer.from(
    hkdfSync("sha256", vaultKey, Buffer.alloc(0), info, KEY_LENGTH),
  )
}

/** Generate a random vault key. */
export function generateVaultKey(): Buffer {
  return randomBytes(KEY_LENGTH)
}

/** The key a vault's entries are encrypted under. */
export function deriveEntryKey(vaultKey: Buffer): Buffer {
  return subkey(vaultKey, "freehold/vault/2/entries")
}

/** The key an audit record's request commitments are made with. */
export function deriveAuditKey(vaultKey: Buffer): Buffer {
  return subkey(vaultKey, "freehold/vault/2/audit")
}

/**
 * Create a vault: a new vault key, and the serialized header that holds it
 * encrypted under `password`.
 *
 * @throws VaultFormatError when `settings` are outside the bounds a reader accepts.
 */
export async function createHeader(
  password: string,
  settings: KdfSettings = DEFAULT_KDF,
): Promise<{ header: string; vaultKey: Buffer }> {
  const kdf = checkedSettings({ ...settings })
  const salt = randomBytes(SALT_LENGTH).toString("base64")
  const vaultKey = generateVaultKey()
  const key = await passwordKey(password, Buffer.from(salt, "base64"), kdf)
  const wrapped = seal(key, vaultKey, headerAad(kdf, salt))
  key.fill(0)
  const header = {
    v: FORMAT_VERSION,
    kdf: { name: "argon2id", version: ARGON2_VERSION, ...kdf, salt },
    wrappedKey: {
      iv: wrapped.iv.toString("base64"),
      ciphertext: wrapped.ciphertext.toString("base64"),
      authTag: wrapped.authTag.toString("base64"),
    },
  }
  return { header: JSON.stringify(header), vaultKey }
}

/**
 * Open a serialized vault header with `password` and return the vault key.
 *
 * @throws VaultFormatError when it is not a header, or its settings are out of bounds.
 * @throws VaultOpenError when the password is wrong or the header is damaged.
 */
export async function openHeader(
  serialized: string,
  password: string,
): Promise<Buffer> {
  let header: unknown
  try {
    header = JSON.parse(serialized)
  } catch {
    throw new VaultFormatError("The vault header is not JSON")
  }
  if (
    !isObject(header) ||
    !isObject(header.kdf) ||
    !isObject(header.wrappedKey)
  ) {
    throw new VaultFormatError("The vault header is not in the vault format")
  }
  if (header.v !== FORMAT_VERSION) {
    throw new VaultFormatError("The vault header is in an unknown version")
  }
  const { kdf } = header
  if (kdf.name !== "argon2id" || kdf.version !== ARGON2_VERSION) {
    throw new VaultFormatError("The vault header names an unknown derivation")
  }
  const settings = checkedSettings(kdf)
  const salt = bytesOf(kdf.salt, "salt", SALT_LENGTH)
  const wrapped = sealedOf(header.wrappedKey)
  if (wrapped.ciphertext.length !== KEY_LENGTH) {
    throw new VaultFormatError(`'ciphertext' must be ${KEY_LENGTH} bytes`)
  }

  const key = await passwordKey(password, salt, settings)
  const vaultKey = open(key, wrapped, headerAad(settings, kdf.salt as string))
  key.fill(0)
  if (vaultKey === null) {
    throw new VaultOpenError("Wrong password, or the vault header is damaged")
  }
  return vaultKey
}

/**
 * Encrypt `plaintext` as the entry stored under `key`.
 *
 * @param entryKey - The vault's entry key, from {@link deriveEntryKey}.
 * @throws VaultFormatError when `key` is reserved for the vault, or `key` or `plaintext` is not well-formed Unicode.
 */
export function encryptEntry(
  plaintext: string,
  entryKey: Buffer,
  key: string,
): EncryptedEntry {
  requireKey(entryKey)
  const sealed = seal(
    entryKey,
    utf8(plaintext, "The entry's plaintext"),
    entryAad(key),
  )
  return {
    v: FORMAT_VERSION,
    iv: sealed.iv.toString("base64"),
    ciphertext: sealed.ciphertext.toString("base64"),
    authTag: sealed.authTag.toString("base64"),
  }
}

/**
 * Decrypt the entry that was read from under `key`.
 *
 * @throws VaultOldFormatError when the entry is in format version 1.
 * @throws VaultFormatError when it is not an entry, or `key` is reserved for the vault or is not well-formed Unicode.
 * @throws VaultOpenError when it is damaged, or was written under another vault key or entry key.
 */
export function decryptEntry(
  entry: unknown,
  entryKey: Buffer,
  key: string,
): string {
  requireKey(entryKey)
  if (!isObject(entry)) {
    throw new VaultFormatError("The entry is not in the vault format")
  }
  const versionOne = ["ciphertext", "iv", "authTag"].every(
    (name) => typeof entry[name] === "string",
  )
  if (entry.v === undefined && versionOne) {
    throw new VaultOldFormatError(
      "The entry is in vault format version 1, which is no longer read",
    )
  }
  if (entry.v !== FORMAT_VERSION) {
    throw new VaultFormatError("The entry is in an unknown version")
  }
  const aad = entryAad(key)
  const plaintext = open(entryKey, sealedOf(entry), aad)
  if (plaintext === null) {
    throw new VaultOpenError(
      "The entry is damaged, or was not written under this vault and key",
    )
  }
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      plaintext,
    )
  } catch {
    throw new VaultOpenError("The entry is damaged")
  }
}

/** Overwrite a key's bytes. */
export function clearKey(key: Buffer): void {
  key.fill(0)
}
