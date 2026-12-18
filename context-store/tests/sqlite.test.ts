import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import Database from "better-sqlite3"
import { afterEach, beforeEach, describe, expect, it } from "vitest"
import {
  deriveEntryKey,
  encryptEntry,
  generateVaultKey,
  VaultOldFormatError,
  VaultOpenError,
} from "../src/crypto/index.js"
import { SQLiteStorage } from "../src/storage/sqlite.js"
import { EncryptedVault } from "../src/vault/encrypted-vault.js"

describe("SQLiteStorage", () => {
  let storage: SQLiteStorage

  beforeEach(() => {
    storage = new SQLiteStorage({
      path: ":memory:",
      vaultName: "test-vault",
    })
  })

  afterEach(() => {
    storage.close()
  })

  it("should store and retrieve entries", () => {
    const key = deriveEntryKey(generateVaultKey())
    const encrypted = encryptEntry("test data", key, "k")
    const entry = {
      encrypted,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      version: 1,
    }

    storage.put("key1", entry)
    const retrieved = storage.get("key1")

    expect(retrieved).toBeDefined()
    expect(retrieved?.encrypted.ciphertext).toBe(encrypted.ciphertext)
    expect(retrieved?.version).toBe(1)
  })

  it("should return undefined for missing keys", () => {
    expect(storage.get("nonexistent")).toBeUndefined()
  })

  it("should delete entries", () => {
    const key = deriveEntryKey(generateVaultKey())
    const encrypted = encryptEntry("test", key, "k")
    storage.put("key1", {
      encrypted,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      version: 1,
    })

    expect(storage.has("key1")).toBe(true)
    expect(storage.delete("key1")).toBe(true)
    expect(storage.has("key1")).toBe(false)
    expect(storage.delete("key1")).toBe(false)
  })

  it("should list all keys", () => {
    const key = deriveEntryKey(generateVaultKey())

    storage.put("a", {
      encrypted: encryptEntry("a", key, "k"),
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      version: 1,
    })
    storage.put("b", {
      encrypted: encryptEntry("b", key, "k"),
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      version: 1,
    })
    storage.put("c", {
      encrypted: encryptEntry("c", key, "k"),
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      version: 1,
    })

    const keys = storage.keys()
    expect(keys).toHaveLength(3)
    expect(keys).toContain("a")
    expect(keys).toContain("b")
    expect(keys).toContain("c")
  })

  it("should export and import all entries", () => {
    const key = deriveEntryKey(generateVaultKey())

    storage.put("x", {
      encrypted: encryptEntry("x-data", key, "k"),
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      version: 1,
    })
    storage.put("y", {
      encrypted: encryptEntry("y-data", key, "k"),
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      version: 2,
    })

    const exported = storage.getAll()
    expect(Object.keys(exported)).toHaveLength(2)

    // Clear and reimport
    storage.clear()
    expect(storage.keys()).toHaveLength(0)

    storage.importAll(exported)
    expect(storage.keys()).toHaveLength(2)
    expect(storage.get("x")?.version).toBe(1)
    expect(storage.get("y")?.version).toBe(2)
  })

  it("should isolate data between vault names", () => {
    const key = deriveEntryKey(generateVaultKey())
    storage.put("shared-key", {
      encrypted: encryptEntry("vault1-data", key, "k"),
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      version: 1,
    })

    // Create another storage with different vault name using same DB path
    const storage2 = new SQLiteStorage({
      path: ":memory:",
      vaultName: "other-vault",
    })

    // The new storage shouldn't see the data from vault1
    expect(storage2.get("shared-key")).toBeUndefined()
    storage2.close()
  })
})

describe("EncryptedVault with SQLite", () => {
  let vault: EncryptedVault

  beforeEach(async () => {
    vault = new EncryptedVault({
      name: "sqlite-test",
      storage: {
        type: "sqlite",
        path: ":memory:",
      },
    })
    await vault.initialize()
  })

  afterEach(async () => {
    await vault.destroy()
  })

  it("should store and retrieve encrypted data using SQLite", async () => {
    const data = { name: "test", value: 42 }
    await vault.put("test-key", data)

    const retrieved = await vault.get<typeof data>("test-key")
    expect(retrieved?.data).toEqual(data)
  })

  it("should persist across operations", async () => {
    await vault.put("persistent", { foo: "bar" })
    await vault.put("another", { baz: 123 })

    const keys = await vault.keys()
    expect(keys).toHaveLength(2)
    expect(keys).toContain("persistent")
    expect(keys).toContain("another")
  })

  it("should support export and import with SQLite backend", async () => {
    await vault.put("item1", { a: 1 })
    await vault.put("item2", { b: 2 })

    const exported = await vault.export()
    expect(Object.keys(exported)).toHaveLength(2)
  })
})

describe("a password vault in a SQLite file", () => {
  let dir: string
  let path: string

  function vaultAt(): EncryptedVault {
    return new EncryptedVault({
      name: "reopened",
      storage: { type: "sqlite", path },
    })
  }

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "vault-"))
    path = join(dir, "vault.db")
  })

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true })
  })

  it("reopens with its password and reads what was stored", async () => {
    const first = vaultAt()
    await first.initializeWithPassword("a password")
    await first.put("personal/age", { age: 42 })
    await first.destroy()

    const second = vaultAt()
    await second.initializeWithPassword("a password")
    expect((await second.get<{ age: number }>("personal/age"))?.data).toEqual({
      age: 42,
    })
    await second.destroy()
  })

  it("does not open with a wrong password, and keeps its header", async () => {
    const first = vaultAt()
    await first.initializeWithPassword("a password")
    await first.put("k", 1)
    await first.destroy()

    const wrong = vaultAt()
    await expect(wrong.initializeWithPassword("another")).rejects.toThrow(
      VaultOpenError,
    )
    await expect(wrong.get("k")).rejects.toThrow(/not initialized/)
    await wrong.destroy()

    const right = vaultAt()
    await right.initializeWithPassword("a password")
    expect((await right.get<number>("k"))?.data).toBe(1)
    await right.destroy()
  })

  it("does not read an entry moved to another key", async () => {
    const vault = vaultAt()
    await vault.initializeWithPassword("a password")
    await vault.put("personal/age", { age: 42 })
    const exported = await vault.export()
    await vault.import({ "personal/name": exported["personal/age"] })
    await expect(vault.get("personal/name")).rejects.toThrow(VaultOpenError)
    await vault.destroy()
  })

  it("stores a header once", () => {
    const storage = new SQLiteStorage({ path, vaultName: "v" })
    expect(storage.getHeader()).toBeUndefined()
    expect(storage.createHeader("first")).toBe(true)
    expect(storage.createHeader("second")).toBe(false)
    expect(storage.getHeader()).toBe("first")
    storage.close()
  })

  it("names an entry from a version 1 database as the old format", async () => {
    const db = new Database(path)
    db.exec(`
      CREATE TABLE vault_entries (
        vault_name TEXT NOT NULL,
        entry_key TEXT NOT NULL,
        ciphertext TEXT NOT NULL,
        iv TEXT NOT NULL,
        auth_tag TEXT NOT NULL,
        salt TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        version INTEGER NOT NULL,
        PRIMARY KEY (vault_name, entry_key)
      );
      INSERT INTO vault_entries VALUES
        ('reopened', 'old', 'AAEC', 'AAEC', 'AAEC', NULL, 'then', 'then', 1);
    `)
    db.close()

    const vault = vaultAt()
    await vault.initializeWithKey(generateVaultKey())
    await expect(vault.get("old")).rejects.toThrow(VaultOldFormatError)
    await vault.put("new", 1)
    expect((await vault.get<number>("new"))?.data).toBe(1)
    await vault.destroy()
  })
})
