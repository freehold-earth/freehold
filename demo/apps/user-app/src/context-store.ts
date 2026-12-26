/**
 * Context Store Client with Client-Side Encryption
 *
 * All encryption/decryption happens in the browser.
 * The server only sees encrypted blobs - zero knowledge of plaintext.
 */

import { argon2idInWorker, type Argon2id } from "./argon2";
import { HEADER_KEY, createVault, decryptEntry, encryptEntry, openVault } from "./crypto";

const CONTEXT_STORE_URL = import.meta.env.VITE_CONTEXT_STORE_URL || "https://localhost:8081";

interface StoredEntry {
  key: string;
  encrypted_data: string;
  created_at: string;
  updated_at: string;
  version: number;
}

export interface ContextEntry<T> {
  key: string;
  data: T;
  createdAt: Date;
  updatedAt: Date;
  version: number;
}

/** The store answered a request with an error status. */
export class StoreHttpError extends Error {
  override name = "StoreHttpError";

  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

/** The store's answer shows that the vault was reset after this client opened it. */
export class StoreResetError extends Error {
  override name = "StoreResetError";

  constructor() {
    super("The vault was reset elsewhere - unlock it again");
  }
}

/** The store gave no answer: it is down, or the network is. */
export class StoreUnreachableError extends Error {
  override name = "StoreUnreachableError";
}

/** Send a request to the store; no answer at all is a StoreUnreachableError. */
async function request(path: string, init?: RequestInit): Promise<Response> {
  try {
    return await fetch(`${CONTEXT_STORE_URL}${path}`, init);
  } catch (cause) {
    throw new StoreUnreachableError("The context store could not be reached", { cause });
  }
}

const EPOCH_HEADER = "X-Store-Epoch";

/**
 * The epoch a store's answer reports: the value that names its contents since the last reset.
 *
 * @throws Error when the answer carries none.
 */
function epochOf(res: Response): string {
  const epoch = res.headers.get(EPOCH_HEADER);
  if (!epoch) {
    throw new Error("The context store did not report its epoch");
  }
  return epoch;
}

export class ContextStoreClient {
  private userId: string;
  private entryKey: CryptoKey | null;
  private epoch: string;
  private resetListener: (() => void) | null = null;
  // Set when the store reports a reset. Every call then rejects, one already under way included.
  private ended = false;

  /**
   * Create a context store client
   * @param userId - Identifies the user/device
   * @param entryKey - The vault's entry key, or null for a client that only lists and resets
   * @param epoch - The store's epoch, from the answer that gave this client its vault
   */
  constructor(userId: string, entryKey: CryptoKey | null, epoch: string) {
    this.userId = userId;
    this.entryKey = entryKey;
    this.epoch = epoch;
  }

  /**
   * Register what to do when the store reports that the vault was reset after this client opened it.
   *
   * The listener runs once. From then on every call rejects with a StoreResetError,
   * including one the store had already answered.
   */
  onReset(listener: () => void): void {
    this.resetListener = listener;
  }

  private key(): CryptoKey {
    if (this.entryKey === null) {
      throw new Error("The vault is locked");
    }
    return this.entryKey;
  }

  /**
   * Send a request and return the answer's JSON.
   *
   * @throws StoreResetError when the answer names an epoch other than this client's,
   *   or another call learned of the reset first.
   */
  private async fetch<T>(path: string, options?: RequestInit): Promise<T> {
    this.requireOpen();
    const res = await request(path, {
      ...options,
      headers: {
        "Content-Type": "application/json",
        "X-User-ID": this.userId,
        ...options?.headers,
      },
    });

    // An answer without the header is not the store's word on the epoch, so it is not a reset.
    const epoch = res.headers.get(EPOCH_HEADER);
    if (!this.ended && epoch !== null && epoch !== this.epoch) {
      this.ended = true;
      const listener = this.resetListener;
      this.resetListener = null;
      listener?.();
    }
    this.requireOpen();
    if (!res.ok) {
      const error = await res.json().catch(() => ({ error: "Unknown error" }));
      this.requireOpen();
      throw new StoreHttpError(error.error || `HTTP ${res.status}`, res.status);
    }

    const body = (await res.json()) as T;
    this.requireOpen();
    return body;
  }

  private requireOpen(): void {
    if (this.ended) throw new StoreResetError();
  }

  /** Send a request that changes the store, naming the epoch this client read. */
  private change<T>(path: string, options: RequestInit): Promise<T> {
    return this.fetch<T>(path, {
      ...options,
      headers: { ...options.headers, [EPOCH_HEADER]: this.epoch },
    });
  }

  /**
   * List all keys in the context store
   */
  async listKeys(): Promise<string[]> {
    const result = await this.fetch<{ keys: string[] }>("/entries");
    return result.keys;
  }

  /**
   * Get and decrypt a value from the context store
   */
  async get<T>(key: string): Promise<ContextEntry<T> | null> {
    try {
      const entry = await this.fetch<StoredEntry>(`/entries/${encodeURIComponent(key)}`);

      // Decrypt client-side
      const plaintext = await decryptEntry(entry.encrypted_data, this.key(), key);
      this.requireOpen();
      const data = JSON.parse(plaintext) as T;

      return {
        key: entry.key,
        data,
        createdAt: new Date(entry.created_at),
        updatedAt: new Date(entry.updated_at),
        version: entry.version,
      };
    } catch (e) {
      // Handle 404 - entry doesn't exist yet
      if (e instanceof StoreHttpError && e.status === 404) {
        return null;
      }
      throw e;
    }
  }

  /**
   * Encrypt and store a value in the context store
   */
  async put<T>(key: string, data: T): Promise<ContextEntry<T>> {
    // Encrypt client-side before sending
    const plaintext = JSON.stringify(data);
    const encryptedData = await encryptEntry(plaintext, this.key(), key);

    const entry = await this.change<StoredEntry>(`/entries/${encodeURIComponent(key)}`, {
      method: "PUT",
      body: JSON.stringify({ encrypted_data: encryptedData }),
    });

    return {
      key: entry.key,
      data,
      createdAt: new Date(entry.created_at),
      updatedAt: new Date(entry.updated_at),
      version: entry.version,
    };
  }

  /**
   * Delete a value from the context store
   */
  async delete(key: string): Promise<boolean> {
    const result = await this.change<{ deleted: boolean }>(`/entries/${encodeURIComponent(key)}`, {
      method: "DELETE",
    });
    return result.deleted;
  }

  /**
   * Remove every entry, the vault header included, in one step.
   *
   * NOTE: Every other client opened before the reset is refused afterwards.
   */
  async reset(): Promise<void> {
    const res = await request("/entries", {
      method: "DELETE",
      headers: { "X-User-ID": this.userId, [EPOCH_HEADER]: this.epoch },
    });
    if (res.status === 412) throw new StoreResetError();
    if (!res.ok) throw new StoreHttpError(`HTTP ${res.status}`, res.status);
    this.epoch = epochOf(res);
  }

  /**
   * Get CRDT sync update (for syncing with other devices)
   */
  async getSyncUpdate(stateVector?: string): Promise<string> {
    const result = await this.fetch<{ update: string }>("/sync", {
      method: "POST",
      body: JSON.stringify({ state_vector: stateVector }),
    });
    return result.update;
  }

  /**
   * Apply a sync update from another device
   */
  async applySyncUpdate(update: string): Promise<void> {
    await this.change<{ applied: boolean }>("/sync/apply", {
      method: "POST",
      body: JSON.stringify({ update }),
    });
  }

  /**
   * Get current state vector for sync negotiation
   */
  async getStateVector(): Promise<string> {
    const result = await this.fetch<{ state_vector: string }>("/sync/state");
    return result.state_vector;
  }
}

/**
 * A client that can list and reset but holds no key, for a vault that is being cleared.
 */
export async function createLockedContextStore(userId: string): Promise<ContextStoreClient> {
  const res = await request("/entries", { headers: { "X-User-ID": userId } });
  if (!res.ok) throw new StoreHttpError(`HTTP ${res.status}`, res.status);
  return new ContextStoreClient(userId, null, epochOf(res));
}

/** What the store holds for a user: its epoch, and the vault header when there is one. */
interface StoredVault {
  epoch: string;
  header: string | null;
}

async function storedVault(userId: string): Promise<StoredVault> {
  const res = await request(`/entries/${encodeURIComponent(HEADER_KEY)}`, {
    headers: { "X-User-ID": userId },
  });
  if (res.status === 404) return { epoch: epochOf(res), header: null };
  if (!res.ok) throw new StoreHttpError(`HTTP ${res.status}`, res.status);
  const entry = (await res.json()) as StoredEntry;
  return { epoch: epochOf(res), header: entry.encrypted_data };
}

/**
 * Open the user's vault with `password`, creating it when the store has none.
 * The password is used here only - it is never sent to the store.
 *
 * @throws VaultOpenError when the vault exists and the password is wrong.
 */
export async function openContextStore(
  userId: string,
  password: string,
  argon2id: Argon2id = argon2idInWorker,
): Promise<ContextStoreClient> {
  const existing = await storedVault(userId);
  if (existing.header !== null) {
    const entryKey = await openVault(existing.header, password, argon2id);
    return new ContextStoreClient(userId, entryKey, existing.epoch);
  }
  const { header, entryKey } = await createVault(password, argon2id);
  const res = await request(`/entries/${encodeURIComponent(HEADER_KEY)}`, {
    method: "PUT",
    // The write succeeds only if no header exists, so a vault is never replaced.
    headers: {
      "Content-Type": "application/json",
      "X-User-ID": userId,
      [EPOCH_HEADER]: existing.epoch,
      "If-None-Match": "*",
    },
    body: JSON.stringify({ encrypted_data: header }),
  });
  if (res.ok) {
    return new ContextStoreClient(userId, entryKey, existing.epoch);
  }
  if (res.status !== 412) {
    throw new StoreHttpError(`HTTP ${res.status}`, res.status);
  }
  // Another device created the vault first; open that one.
  const created = await storedVault(userId);
  if (created.header === null) {
    throw new Error("The vault header could not be stored");
  }
  return new ContextStoreClient(userId, await openVault(created.header, password, argon2id), created.epoch);
}
