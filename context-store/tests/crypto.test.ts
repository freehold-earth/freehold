import * as nodeCrypto from "node:crypto"
import { readFileSync } from "node:fs"
import { describe, expect, it, vi } from "vitest"
import {
  clearKey,
  createHeader,
  decryptEntry,
  deriveAuditKey,
  deriveEntryKey,
  encryptEntry,
  generateVaultKey,
  HEADER_KEY,
  openHeader,
  VaultFormatError,
  VaultOldFormatError,
  VaultOpenError,
} from "../src/crypto/index.js"

// The real derivation, wrapped so a test can tell whether it ran.
vi.mock("node:crypto", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:crypto")>()
  return { ...actual, argon2: vi.fn(actual.argon2) }
})

const vectors = JSON.parse(
  readFileSync(
    new URL("../../docs/architecture/vault-test-vectors.json", import.meta.url),
    "utf8",
  ),
)
const header = JSON.stringify(vectors.header)

/** The vector header with one change applied to a copy of it. */
function alteredHeader(change: (header: typeof vectors.header) => void) {
  const copy = structuredClone(vectors.header)
  change(copy)
  return JSON.stringify(copy)
}

describe("the shared test vectors", () => {
  it("opens the header and derives every key", async () => {
    const vaultKey = await openHeader(header, vectors.password)
    expect(vaultKey.toString("hex")).toBe(vectors.vaultKey)
    expect(deriveEntryKey(vaultKey).toString("hex")).toBe(vectors.entryKey)
    expect(deriveAuditKey(vaultKey).toString("hex")).toBe(vectors.auditKey)
  })

  it("opens the header with the password in another Unicode form", async () => {
    const composed = vectors.password.normalize("NFC")
    expect(composed).not.toBe(vectors.password)
    const vaultKey = await openHeader(header, composed)
    expect(vaultKey.toString("hex")).toBe(vectors.vaultKey)
  })

  it("decrypts every entry", () => {
    const entryKey = Buffer.from(vectors.entryKey, "hex")
    expect(vectors.entries.length).toBeGreaterThan(0)
    for (const { key, plaintext, entry } of vectors.entries) {
      expect(decryptEntry(entry, entryKey, key)).toBe(plaintext)
    }
  })
})

describe("a vault header", () => {
  it("is never stored under a scope", () => {
    expect(HEADER_KEY).toBe(".vault/header")
  })

  it("opens with its password and gives back the vault key", async () => {
    const { header, vaultKey } = await createHeader("a password")
    expect(vaultKey.length).toBe(32)
    expect((await openHeader(header, "a password")).equals(vaultKey)).toBe(true)
    expect(JSON.parse(header).kdf).toMatchObject({
      name: "argon2id",
      version: 19,
      memoryKiB: 65536,
      passes: 3,
      lanes: 4,
    })
  })

  it("makes a new vault key and salt each time", async () => {
    const first = await createHeader("a password")
    const second = await createHeader("a password")
    expect(first.vaultKey.equals(second.vaultKey)).toBe(false)
    expect(JSON.parse(first.header).kdf.salt).not.toBe(
      JSON.parse(second.header).kdf.salt,
    )
  })

  it("does not open with a wrong password", async () => {
    await expect(openHeader(header, "wrong")).rejects.toThrow(VaultOpenError)
  })

  it("does not open once its settings, salt or key are altered", async () => {
    const altered = [
      alteredHeader((h) => {
        h.kdf.passes = 4
      }),
      alteredHeader((h) => {
        h.kdf.salt = Buffer.alloc(16, 1).toString("base64")
      }),
      alteredHeader((h) => {
        h.wrappedKey.authTag = Buffer.alloc(16).toString("base64")
      }),
    ]
    for (const serialized of altered) {
      await expect(openHeader(serialized, vectors.password)).rejects.toThrow(
        VaultOpenError,
      )
    }
  })

  it("is refused before any work when its settings are out of bounds", async () => {
    const outOfBounds = [
      alteredHeader((h) => {
        h.kdf.memoryKiB = 4 * 1048576
      }),
      alteredHeader((h) => {
        h.kdf.memoryKiB = 1024
      }),
      alteredHeader((h) => {
        h.kdf.passes = 1
      }),
      alteredHeader((h) => {
        h.kdf.passes = 1000
      }),
      alteredHeader((h) => {
        h.kdf.lanes = 0
      }),
      alteredHeader((h) => {
        h.kdf.lanes = 2.5
      }),
    ]
    vi.mocked(nodeCrypto.argon2).mockClear()
    for (const serialized of outOfBounds) {
      await expect(openHeader(serialized, vectors.password)).rejects.toThrow(
        VaultFormatError,
      )
    }
    expect(nodeCrypto.argon2).not.toHaveBeenCalled()
    await openHeader(header, vectors.password)
    expect(nodeCrypto.argon2).toHaveBeenCalledTimes(1)
  })

  it("is not created with settings a reader would refuse", async () => {
    vi.mocked(nodeCrypto.argon2).mockClear()
    for (const settings of [
      { memoryKiB: 65536, passes: 1, lanes: 4 },
      { memoryKiB: 1024, passes: 3, lanes: 4 },
      { memoryKiB: 65536, passes: 3, lanes: 2.5 },
    ]) {
      await expect(createHeader("a password", settings)).rejects.toThrow(
        VaultFormatError,
      )
    }
    expect(nodeCrypto.argon2).not.toHaveBeenCalled()
    const custom = await createHeader("a password", {
      memoryKiB: 19456,
      passes: 2,
      lanes: 1,
    })
    expect(
      (await openHeader(custom.header, "a password")).equals(custom.vaultKey),
    ).toBe(true)
  })

  it("is refused when it is not a version 2 header", async () => {
    const malformed = [
      "not json",
      "[]",
      "{}",
      alteredHeader((h) => {
        h.v = 3
      }),
      alteredHeader((h) => {
        h.kdf.name = "pbkdf2"
      }),
      alteredHeader((h) => {
        h.kdf.salt = "AAEC"
      }),
      alteredHeader((h) => {
        h.wrappedKey.iv = "not base64!"
      }),
      alteredHeader((h) => {
        h.wrappedKey.ciphertext = "AAEC"
      }),
    ]
    for (const serialized of malformed) {
      await expect(openHeader(serialized, vectors.password)).rejects.toThrow(
        VaultFormatError,
      )
    }
  })
})

describe("an entry", () => {
  const entryKey = deriveEntryKey(generateVaultKey())

  it("round-trips under its key", () => {
    const entry = encryptEntry('{"a":1} ☃', entryKey, "personal/age")
    expect(entry.v).toBe(2)
    expect(decryptEntry(entry, entryKey, "personal/age")).toBe('{"a":1} ☃')
    expect(
      decryptEntry(JSON.parse(JSON.stringify(entry)), entryKey, "personal/age"),
    ).toBe('{"a":1} ☃')
  })

  it("uses a fresh nonce for every encryption", () => {
    const first = encryptEntry("same", entryKey, "k")
    const second = encryptEntry("same", entryKey, "k")
    expect(first.iv).not.toBe(second.iv)
    expect(first.ciphertext).not.toBe(second.ciphertext)
  })

  it("does not open under another key name, vault key or after damage", () => {
    const entry = encryptEntry("secret", entryKey, "personal/age")
    expect(() => decryptEntry(entry, entryKey, "personal/name")).toThrow(
      VaultOpenError,
    )
    const otherKey = deriveEntryKey(generateVaultKey())
    expect(() => decryptEntry(entry, otherKey, "personal/age")).toThrow(
      VaultOpenError,
    )
    const damaged = { ...entry, authTag: Buffer.alloc(16).toString("base64") }
    expect(() => decryptEntry(damaged, entryKey, "personal/age")).toThrow(
      VaultOpenError,
    )
  })

  it("is not encrypted directly under the vault key", () => {
    const vaultKey = generateVaultKey()
    const entry = encryptEntry("secret", deriveEntryKey(vaultKey), "k")
    expect(() => decryptEntry(entry, vaultKey, "k")).toThrow(VaultOpenError)
  })

  it("refuses a key that is not well-formed Unicode", () => {
    expect(() => encryptEntry("x", entryKey, "personal/\uD800")).toThrow(
      VaultFormatError,
    )
    const entry = encryptEntry("x", entryKey, "personal/a")
    expect(() => decryptEntry(entry, entryKey, "personal/\uD801")).toThrow(
      VaultFormatError,
    )
    const paired = encryptEntry("x", entryKey, "personal/\uD83D\uDE00")
    expect(decryptEntry(paired, entryKey, "personal/\uD83D\uDE00")).toBe("x")
  })

  it("refuses a key that is reserved for the vault", () => {
    for (const key of [".vault/header", ".vault/anything"]) {
      expect(() => encryptEntry("x", entryKey, key)).toThrow(/reserved/)
      const entry = encryptEntry("x", entryKey, "personal/a")
      expect(() => decryptEntry(entry, entryKey, key)).toThrow(VaultFormatError)
    }
  })

  it("refuses plaintext and a password that are not well-formed Unicode", async () => {
    expect(() => encryptEntry("a\uD800", entryKey, "k")).toThrow(
      VaultFormatError,
    )
    vi.mocked(nodeCrypto.argon2).mockClear()
    await expect(createHeader("pass\uDC00word")).rejects.toThrow(
      VaultFormatError,
    )
    await expect(openHeader(header, "pass\uDC00word")).rejects.toThrow(
      VaultFormatError,
    )
    expect(nodeCrypto.argon2).not.toHaveBeenCalled()
  })

  it("reads plaintext back exactly, and refuses bytes that are not UTF-8", () => {
    const withMark = encryptEntry("\uFEFFabc", entryKey, "k")
    expect(decryptEntry(withMark, entryKey, "k")).toBe("\uFEFFabc")

    const iv = Buffer.alloc(12, 7)
    const cipher = nodeCrypto.createCipheriv("aes-256-gcm", entryKey, iv)
    cipher.setAAD(Buffer.from("freehold/vault/2/entry:k"))
    const ciphertext = Buffer.concat([
      cipher.update(Buffer.from([0xff, 0xfe])),
      cipher.final(),
    ])
    const notText = {
      v: 2,
      iv: iv.toString("base64"),
      ciphertext: ciphertext.toString("base64"),
      authTag: cipher.getAuthTag().toString("base64"),
    }
    expect(() => decryptEntry(notText, entryKey, "k")).toThrow(VaultOpenError)
  })

  it("names a version 1 entry as the old format", () => {
    const versionOne = { ciphertext: "AAEC", iv: "AAEC", authTag: "AAEC" }
    expect(() => decryptEntry(versionOne, entryKey, "k")).toThrow(
      VaultOldFormatError,
    )
    expect(() =>
      decryptEntry({ ...versionOne, salt: "AAEC" }, entryKey, "k"),
    ).toThrow(VaultOldFormatError)
  })

  it("is refused when it is not an entry", () => {
    for (const bad of [
      null,
      "text",
      [],
      {},
      { v: 3 },
      { v: 2, iv: 7 },
      { ciphertext: "AAEC" },
      { ciphertext: "AAEC", iv: "AAEC" },
    ]) {
      expect(() => decryptEntry(bad, entryKey, "k")).toThrow(VaultFormatError)
    }
  })

  it("needs a 32-byte key", () => {
    expect(() => encryptEntry("x", Buffer.alloc(16), "k")).toThrow(/32 bytes/)
    expect(() => deriveEntryKey(Buffer.alloc(16))).toThrow(/32 bytes/)
  })
})

describe("clearKey", () => {
  it("overwrites the key", () => {
    const key = generateVaultKey()
    clearKey(key)
    expect(key.equals(Buffer.alloc(32))).toBe(true)
  })
})
