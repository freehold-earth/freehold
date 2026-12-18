/**
 * Freehold Context Store
 *
 * Layer 1: Encrypted local-first data storage with CRDT sync
 */

export type { EncryptedEntry, KdfSettings } from "./crypto/index.js"
// Crypto utilities
export {
  clearKey,
  createHeader,
  DEFAULT_KDF,
  decryptEntry,
  deriveAuditKey,
  deriveEntryKey,
  encryptEntry,
  generateVaultKey,
  HEADER_KEY,
  openHeader,
  VaultError,
  VaultFormatError,
  VaultOldFormatError,
  VaultOpenError,
} from "./crypto/index.js"
// Semantic search
export type {
  Embedder,
  EmbeddingDtype,
  EmbeddingRole,
  PipelineSettings,
  SemanticIndexOptions,
  TransformersEmbedderOptions,
} from "./embeddings/index.js"
export { SemanticIndex, TransformersEmbedder } from "./embeddings/index.js"
export type { SQLiteStorageOptions, StoredEntry } from "./storage/sqlite.js"
// Storage
export { SQLiteStorage } from "./storage/sqlite.js"
export type {
  SyncEvent,
  SyncedData,
  SyncedEntry,
  SyncStatus,
} from "./sync/crdt-sync.js"
export { CRDTSync } from "./sync/crdt-sync.js"
export { ContextStore } from "./vault/context-store.js"
export { EncryptedVault } from "./vault/encrypted-vault.js"
export type { SyncedVaultConfig } from "./vault/synced-vault.js"
export { SyncedVault } from "./vault/synced-vault.js"
// Types
export type {
  ContextStoreConfig,
  StorageConfig,
  SyncConfig,
  VaultConfig,
  VaultData,
} from "./vault/types.js"
export type { VectorSearchResult, VectorStoreOptions } from "./vectors/index.js"
export { SQLiteVectorStore } from "./vectors/index.js"
