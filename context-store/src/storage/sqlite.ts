/**
 * SQLite Storage Layer for Freehold Context Store
 *
 * Provides persistent storage using better-sqlite3. All data is stored
 * encrypted - SQLite just provides the persistence layer.
 */

import Database from "better-sqlite3"
import type { EncryptedEntry } from "../crypto/index.js"

export interface StoredEntry {
  encrypted: EncryptedEntry
  createdAt: string
  updatedAt: string
  version: number
}

/**
 * The stored entry of a row.
 *
 * NOTE: A row written before the format column existed has no version, and is
 * returned without one so that decryption names it as the old format.
 */
function encryptedOf(row: {
  format: number | null
  ciphertext: string
  iv: string
  auth_tag: string
}): EncryptedEntry {
  const fields = {
    iv: row.iv,
    ciphertext: row.ciphertext,
    authTag: row.auth_tag,
  }
  if (row.format === null) return fields as EncryptedEntry
  return { v: row.format as EncryptedEntry["v"], ...fields }
}

export interface SQLiteStorageOptions {
  /** Path to database file. Use ":memory:" for in-memory database */
  path: string
  /** Vault name/namespace for this storage instance */
  vaultName: string
}

/**
 * SQLite-backed storage for encrypted vault entries
 */
export class SQLiteStorage {
  private db: Database.Database
  private vaultName: string
  private stmts: {
    get: Database.Statement
    put: Database.Statement
    delete: Database.Statement
    keys: Database.Statement
    has: Database.Statement
    all: Database.Statement
    clear: Database.Statement
  }

  constructor(options: SQLiteStorageOptions) {
    this.vaultName = options.vaultName
    this.db = new Database(options.path)

    // Enable WAL mode for better concurrency
    this.db.pragma("journal_mode = WAL")

    // Create table if it doesn't exist
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS vault_entries (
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

      CREATE INDEX IF NOT EXISTS idx_vault_name ON vault_entries(vault_name);

      CREATE TABLE IF NOT EXISTS vault_headers (
        vault_name TEXT PRIMARY KEY,
        header TEXT NOT NULL
      );
    `)
    const columns = this.db.pragma("table_info(vault_entries)") as {
      name: string
    }[]
    if (!columns.some((column) => column.name === "format")) {
      this.db.exec("ALTER TABLE vault_entries ADD COLUMN format INTEGER")
    }

    // Prepare statements for better performance
    this.stmts = {
      get: this.db.prepare(`
        SELECT format, ciphertext, iv, auth_tag, created_at, updated_at, version
        FROM vault_entries
        WHERE vault_name = ? AND entry_key = ?
      `),
      put: this.db.prepare(`
        INSERT OR REPLACE INTO vault_entries
        (vault_name, entry_key, format, ciphertext, iv, auth_tag, created_at, updated_at, version)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `),
      delete: this.db.prepare(`
        DELETE FROM vault_entries
        WHERE vault_name = ? AND entry_key = ?
      `),
      keys: this.db.prepare(`
        SELECT entry_key FROM vault_entries WHERE vault_name = ?
      `),
      has: this.db.prepare(`
        SELECT 1 FROM vault_entries WHERE vault_name = ? AND entry_key = ? LIMIT 1
      `),
      all: this.db.prepare(`
        SELECT entry_key, format, ciphertext, iv, auth_tag, created_at, updated_at, version
        FROM vault_entries
        WHERE vault_name = ?
      `),
      clear: this.db.prepare(`
        DELETE FROM vault_entries WHERE vault_name = ?
      `),
    }
  }

  /**
   * Get an entry from storage
   */
  get(key: string): StoredEntry | undefined {
    const row = this.stmts.get.get(this.vaultName, key) as
      | {
          ciphertext: string
          iv: string
          auth_tag: string
          format: number | null
          created_at: string
          updated_at: string
          version: number
        }
      | undefined

    if (!row) {
      return undefined
    }

    return {
      encrypted: encryptedOf(row),
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      version: row.version,
    }
  }

  /**
   * Store an entry
   */
  put(key: string, entry: StoredEntry): void {
    this.stmts.put.run(
      this.vaultName,
      key,
      entry.encrypted.v,
      entry.encrypted.ciphertext,
      entry.encrypted.iv,
      entry.encrypted.authTag,
      entry.createdAt,
      entry.updatedAt,
      entry.version,
    )
  }

  /**
   * Delete an entry
   */
  /** The vault's header, if it has one. */
  getHeader(): string | undefined {
    const row = this.db
      .prepare("SELECT header FROM vault_headers WHERE vault_name = ?")
      .get(this.vaultName) as { header: string } | undefined
    return row?.header
  }

  /** Store the vault's header, or return false when it already has one. */
  createHeader(header: string): boolean {
    const result = this.db
      .prepare(
        "INSERT OR IGNORE INTO vault_headers (vault_name, header) VALUES (?, ?)",
      )
      .run(this.vaultName, header)
    return result.changes > 0
  }

  delete(key: string): boolean {
    const result = this.stmts.delete.run(this.vaultName, key)
    return result.changes > 0
  }

  /**
   * Get all keys in this vault
   */
  keys(): string[] {
    const rows = this.stmts.keys.all(this.vaultName) as { entry_key: string }[]
    return rows.map((row) => row.entry_key)
  }

  /**
   * Check if a key exists
   */
  has(key: string): boolean {
    return this.stmts.has.get(this.vaultName, key) !== undefined
  }

  /**
   * Get all entries for export
   */
  getAll(): Record<string, StoredEntry> {
    const rows = this.stmts.all.all(this.vaultName) as {
      entry_key: string
      ciphertext: string
      iv: string
      auth_tag: string
      format: number | null
      created_at: string
      updated_at: string
      version: number
    }[]

    const result: Record<string, StoredEntry> = {}
    for (const row of rows) {
      result[row.entry_key] = {
        encrypted: encryptedOf(row),
        createdAt: row.created_at,
        updatedAt: row.updated_at,
        version: row.version,
      }
    }
    return result
  }

  /**
   * Import entries (for sync/restore)
   */
  importAll(entries: Record<string, StoredEntry>): void {
    const transaction = this.db.transaction(() => {
      for (const [key, entry] of Object.entries(entries)) {
        this.put(key, entry)
      }
    })
    transaction()
  }

  /**
   * Clear all entries in this vault
   */
  clear(): void {
    this.stmts.clear.run(this.vaultName)
  }

  /**
   * Close the database connection
   */
  close(): void {
    this.db.close()
  }
}
