/**
 * Encrypted Vault - Secure storage for a category of personal data
 *
 * All data is encrypted at rest using AES-256-GCM before storage.
 * Supports both in-memory (for testing) and SQLite (for persistence) backends.
 */

import {
  clearKey,
  createHeader,
  decryptEntry,
  deriveEntryKey,
  encryptEntry,
  generateVaultKey,
  openHeader,
} from "../crypto/index.js"
import { SQLiteStorage, type StoredEntry } from "../storage/sqlite.js"
import type { StorageConfig, VaultConfig, VaultData } from "./types.js"

/**
 * Storage backend interface
 */
interface StorageBackend {
  get(key: string): StoredEntry | undefined
  put(key: string, entry: StoredEntry): void
  getHeader(): string | undefined
  createHeader(header: string): boolean
  delete(key: string): boolean
  keys(): string[]
  has(key: string): boolean
  getAll(): Record<string, StoredEntry>
  importAll(entries: Record<string, StoredEntry>): void
  clear(): void
  close(): void
}

/**
 * In-memory storage backend
 */
class MemoryStorage implements StorageBackend {
  private data: Map<string, StoredEntry> = new Map()
  private header: string | undefined

  getHeader(): string | undefined {
    return this.header
  }

  createHeader(header: string): boolean {
    if (this.header !== undefined) return false
    this.header = header
    return true
  }

  get(key: string): StoredEntry | undefined {
    return this.data.get(key)
  }

  put(key: string, entry: StoredEntry): void {
    this.data.set(key, entry)
  }

  delete(key: string): boolean {
    return this.data.delete(key)
  }

  keys(): string[] {
    return Array.from(this.data.keys())
  }

  has(key: string): boolean {
    return this.data.has(key)
  }

  getAll(): Record<string, StoredEntry> {
    const result: Record<string, StoredEntry> = {}
    for (const [key, entry] of this.data.entries()) {
      result[key] = { ...entry }
    }
    return result
  }

  importAll(entries: Record<string, StoredEntry>): void {
    for (const [key, entry] of Object.entries(entries)) {
      this.data.set(key, entry)
    }
  }

  clear(): void {
    this.data.clear()
  }

  close(): void {
    this.clear()
  }
}

export class EncryptedVault {
  private config: VaultConfig
  private storage: StorageBackend
  private entryKey: Buffer | null = null
  private initialized = false

  constructor(config: VaultConfig) {
    this.config = {
      schemaVersion: "1.0",
      storage: { type: "memory" },
      ...config,
    }

    // Create storage backend
    this.storage = this.createStorage(this.config.storage!)
  }

  private createStorage(storageConfig: StorageConfig): StorageBackend {
    if (storageConfig.type === "sqlite") {
      const path = storageConfig.path ?? `${this.config.name}.db`
      return new SQLiteStorage({
        path,
        vaultName: this.config.name,
      })
    }
    return new MemoryStorage()
  }

  /**
   * Initialize the vault with a random key
   */
  async initialize(): Promise<void> {
    this.useVaultKey(generateVaultKey())
  }

  /**
   * Open the vault with its password, creating it when it has no header yet.
   *
   * @throws VaultOpenError when the vault exists and the password is wrong.
   */
  async initializeWithPassword(password: string): Promise<void> {
    const existing = this.storage.getHeader()
    if (existing !== undefined) {
      this.useVaultKey(await openHeader(existing, password))
      return
    }
    const { header, vaultKey } = await createHeader(password)
    if (this.storage.createHeader(header)) {
      this.useVaultKey(vaultKey)
      return
    }
    // Another opener created the vault while this one derived its key.
    clearKey(vaultKey)
    const created = this.storage.getHeader()
    if (created === undefined) {
      throw new Error("The vault header could not be stored")
    }
    this.useVaultKey(await openHeader(created, password))
  }

  /**
   * Initialize the vault with an existing vault key
   */
  async initializeWithKey(key: Buffer): Promise<void> {
    if (key.length !== 32) {
      throw new Error("Key must be 32 bytes (256 bits)")
    }
    this.useVaultKey(Buffer.from(key)) // Copy to avoid external mutation
  }

  private useVaultKey(vaultKey: Buffer): void {
    this.entryKey = deriveEntryKey(vaultKey)
    clearKey(vaultKey)
    this.initialized = true
  }

  /**
   * Store data in the vault (encrypted)
   */
  async put<T>(key: string, value: T): Promise<VaultData<T>> {
    this.ensureInitialized()

    const now = new Date()
    const existing = this.storage.get(key)

    // Serialize and encrypt the data
    const plaintext = JSON.stringify(value)
    const encrypted = encryptEntry(plaintext, this.entryKey!, key)

    const entry: StoredEntry = {
      encrypted,
      createdAt: existing?.createdAt ?? now.toISOString(),
      updatedAt: now.toISOString(),
      version: (existing?.version ?? 0) + 1,
    }

    this.storage.put(key, entry)

    return {
      id: key,
      data: value,
      createdAt: existing?.createdAt ? new Date(existing.createdAt) : now,
      updatedAt: now,
      version: entry.version,
    }
  }

  /**
   * Retrieve and decrypt data from the vault
   */
  async get<T>(key: string): Promise<VaultData<T> | undefined> {
    this.ensureInitialized()

    const entry = this.storage.get(key)
    if (!entry) {
      return undefined
    }

    // Decrypt and deserialize
    const plaintext = decryptEntry(entry.encrypted, this.entryKey!, key)
    const data = JSON.parse(plaintext) as T

    return {
      id: key,
      data,
      createdAt: new Date(entry.createdAt),
      updatedAt: new Date(entry.updatedAt),
      version: entry.version,
    }
  }

  /**
   * Delete data from the vault
   */
  async delete(key: string): Promise<boolean> {
    this.ensureInitialized()
    return this.storage.delete(key)
  }

  /**
   * List all keys in the vault
   */
  async keys(): Promise<string[]> {
    this.ensureInitialized()
    return this.storage.keys()
  }

  /**
   * Check if a key exists
   */
  async has(key: string): Promise<boolean> {
    this.ensureInitialized()
    return this.storage.has(key)
  }

  /**
   * Get vault metadata
   */
  getConfig(): VaultConfig {
    return { ...this.config }
  }

  /**
   * Export encrypted data for persistence/sync
   */
  async export(): Promise<Record<string, StoredEntry>> {
    this.ensureInitialized()
    return this.storage.getAll()
  }

  /**
   * Import encrypted data from persistence/sync
   */
  async import(data: Record<string, StoredEntry>): Promise<void> {
    this.ensureInitialized()
    this.storage.importAll(data)
  }

  /**
   * Destroy the vault and cleanup resources
   */
  async destroy(): Promise<void> {
    // Securely clear the encryption key from memory
    if (this.entryKey) {
      clearKey(this.entryKey)
      this.entryKey = null
    }
    this.storage.close()
    this.initialized = false
  }

  private ensureInitialized(): void {
    if (!this.initialized || !this.entryKey) {
      throw new Error("Vault not initialized. Call initialize() first.")
    }
  }
}
