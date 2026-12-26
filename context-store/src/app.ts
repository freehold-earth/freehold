/**
 * The context store's request handling: an encrypted blob store with CRDT
 * sync, one SQLite database per user.
 *
 * IMPORTANT: The store has ZERO knowledge of encryption keys. All
 * encryption and decryption happens client-side; it stores and returns
 * pre-encrypted blobs. In production it runs locally on the user's device.
 *
 * A browser reaches it only from an origin on the allowlist: CORS withholds
 * the response from any other page, and a request that changes state is
 * refused outright, since CORS alone would still let it run.
 */

import { randomBytes } from "node:crypto"
import * as fs from "node:fs"
import type { IncomingMessage, ServerResponse } from "node:http"
import * as path from "node:path"
import Database from "better-sqlite3"
import * as Y from "yjs"

/**
 * Entry stored in the database (already encrypted by client)
 */
interface StoredEntry {
  key: string
  /** The encrypted data blob (client encrypts before sending) */
  encrypted_data: string
  created_at: string
  updated_at: string
  version: number
}

/** What must be true of an entry for a write to it to go ahead. */
type WriteCondition = { kind: "absent" } | { kind: "version"; version: number }

/**
 * Keys under this prefix hold what the rest of a user's entries depend on.
 * Such an entry is removed only by a reset, and device sync never changes it.
 */
const RESERVED_PREFIX = ".vault/"

/** A change that named an epoch other than the store's current one. */
class StaleEpoch extends Error {
  constructor() {
    super("The store was reset after this client read it")
  }
}

/** A change to a reserved entry that only a reset may make. */
class ReservedEntry extends Error {}

/**
 * Per-user storage instance
 */
class UserStorage {
  private db: Database.Database
  private doc: Y.Doc

  constructor(dbPath: string) {
    this.db = new Database(dbPath)
    this.db.pragma("journal_mode = WAL")

    // Create tables
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS entries (
        key TEXT PRIMARY KEY,
        encrypted_data TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        version INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS crdt_state (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        state BLOB NOT NULL
      );

      CREATE TABLE IF NOT EXISTS store_epoch (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        epoch TEXT NOT NULL
      );
    `)
    this.db
      .prepare("INSERT OR IGNORE INTO store_epoch (id, epoch) VALUES (1, ?)")
      .run(newEpoch())

    // Initialize Yjs doc for CRDT sync
    this.doc = new Y.Doc()
    this.loadCRDTState()
  }

  private loadCRDTState(): void {
    const row = this.db
      .prepare("SELECT state FROM crdt_state WHERE id = 1")
      .get() as { state: Buffer } | undefined
    if (row) {
      Y.applyUpdate(this.doc, new Uint8Array(row.state))
    }
  }

  private saveCRDTState(): void {
    const state = Y.encodeStateAsUpdate(this.doc)
    this.db
      .prepare("INSERT OR REPLACE INTO crdt_state (id, state) VALUES (1, ?)")
      .run(Buffer.from(state))
  }

  /**
   * The value that names this store's contents since its last reset.
   *
   * A reset replaces it with one that has not been used before, so a client
   * that read the store before the reset no longer names the current one.
   */
  epoch(): string {
    const row = this.db
      .prepare("SELECT epoch FROM store_epoch WHERE id = 1")
      .get() as { epoch: string }
    return row.epoch
  }

  private requireEpoch(epoch: string): void {
    if (epoch !== this.epoch()) throw new StaleEpoch()
  }

  keys(): string[] {
    const rows = this.db.prepare("SELECT key FROM entries").all() as {
      key: string
    }[]
    return rows.map((r) => r.key)
  }

  get(key: string): StoredEntry | null {
    const row = this.db
      .prepare("SELECT * FROM entries WHERE key = ?")
      .get(key) as StoredEntry | undefined
    return row || null
  }

  /**
   * Store an entry, or return null when the guard's condition does not hold for it.
   *
   * @throws StaleEpoch when the guard names an epoch that is not current.
   */
  put(
    key: string,
    encryptedData: string,
    guard: WriteGuard,
  ): StoredEntry | null {
    this.requireEpoch(guard.epoch)
    const condition = guard.condition
    const now = new Date().toISOString()
    const existing = this.get(key)
    if (condition?.kind === "absent" && existing) return null
    if (
      condition?.kind === "version" &&
      existing?.version !== condition.version
    )
      return null
    const version = (existing?.version ?? 0) + 1

    this.db
      .prepare(`
      INSERT OR REPLACE INTO entries (key, encrypted_data, created_at, updated_at, version)
      VALUES (?, ?, ?, ?, ?)
    `)
      .run(key, encryptedData, existing?.created_at ?? now, now, version)

    // Update CRDT
    const entries = this.doc.getMap("entries")
    this.doc.transact(() => {
      entries.set(key, {
        encrypted_data: encryptedData,
        updated_at: now,
        version,
      })
    })
    this.saveCRDTState()

    return {
      key,
      encrypted_data: encryptedData,
      created_at: existing?.created_at ?? now,
      updated_at: now,
      version,
    }
  }

  /**
   * Remove an entry, and say whether there was one.
   *
   * @throws StaleEpoch when `epoch` is not current.
   * @throws ReservedEntry when the key is reserved.
   */
  delete(key: string, epoch: string): boolean {
    this.requireEpoch(epoch)
    if (key.startsWith(RESERVED_PREFIX)) {
      throw new ReservedEntry("A reserved entry is removed only by a reset")
    }
    const result = this.db.prepare("DELETE FROM entries WHERE key = ?").run(key)
    if (result.changes > 0) {
      const entries = this.doc.getMap("entries")
      this.doc.transact(() => {
        entries.delete(key)
      })
      this.saveCRDTState()
      return true
    }
    return false
  }

  getStateVector(): Uint8Array {
    return Y.encodeStateVector(this.doc)
  }

  getUpdatesSince(stateVector: Uint8Array): Uint8Array {
    return Y.encodeStateAsUpdate(this.doc, stateVector)
  }

  /**
   * Remove every entry and the sync state, and return the new epoch.
   *
   * @throws StaleEpoch when `epoch` is not current.
   */
  reset(epoch: string): string {
    this.requireEpoch(epoch)
    const next = newEpoch()
    this.db.transaction(() => {
      this.db.prepare("DELETE FROM entries").run()
      this.db.prepare("DELETE FROM crdt_state").run()
      this.db.prepare("UPDATE store_epoch SET epoch = ? WHERE id = 1").run(next)
    })()
    this.doc.destroy()
    this.doc = new Y.Doc()
    return next
  }

  /**
   * Merge another device's update into the store.
   *
   * @throws StaleEpoch when `epoch` is not current.
   * @throws ReservedEntry when the update would change or remove a reserved entry.
   */
  applyUpdate(update: Uint8Array, epoch: string): void {
    this.requireEpoch(epoch)
    const merged = new Y.Doc()
    Y.applyUpdate(merged, Y.encodeStateAsUpdate(this.doc))
    Y.applyUpdate(merged, update)
    const before = this.doc.getMap("entries")
    const after = merged.getMap("entries")
    const changed = this.keys().some(
      (key) =>
        key.startsWith(RESERVED_PREFIX) &&
        JSON.stringify(after.get(key)) !== JSON.stringify(before.get(key)),
    )
    merged.destroy()
    if (changed) {
      throw new ReservedEntry("The update would change a reserved entry")
    }

    Y.applyUpdate(this.doc, update)
    this.saveCRDTState()

    // Sync CRDT entries to SQLite
    const entries = this.doc.getMap("entries")
    entries.forEach((value, key) => {
      const entry = value as {
        encrypted_data: string
        updated_at: string
        version: number
      }
      const existing = this.get(key)
      if (!existing || existing.version < entry.version) {
        const now = new Date().toISOString()
        this.db
          .prepare(`
          INSERT OR REPLACE INTO entries (key, encrypted_data, created_at, updated_at, version)
          VALUES (?, ?, ?, ?, ?)
        `)
          .run(
            key,
            entry.encrypted_data,
            existing?.created_at ?? now,
            entry.updated_at,
            entry.version,
          )
      }
    })
  }

  close(): void {
    this.doc.destroy()
    this.db.close()
  }
}

/** What a write must present: the epoch it read, and any condition on the entry. */
interface WriteGuard {
  epoch: string
  condition?: WriteCondition
}

/** An epoch that has not been used before: 128 random bits in hex. */
function newEpoch(): string {
  return randomBytes(16).toString("hex")
}

// The id names the user's database file, so it is a token: the same shape the
// agent accepts, never a path. A missing header still means the shared default.
const USER_ID = /^[A-Za-z0-9._-]{1,128}$/

/** The browser origins a store answers out of the box: the demo apps' pages. */
export const DEFAULT_ORIGINS: readonly string[] = [
  "https://localhost:4501", // demo user app, compose.
  "https://localhost:4502", // demo business app, compose.
  "https://localhost:3000", // demo user app, vite dev.
  "https://localhost:3001", // demo business app, vite dev.
]

/**
 * Parse an allowlist of browser origins from a comma-separated value.
 *
 * Each is `https://` and a host, as a browser serializes an origin, and is
 * returned in that form (lower-case host, no `:443`, no trailing slash),
 * since the checks against the Origin header are exact. A wildcard is never
 * an origin.
 *
 * @param value - Comma-separated origins, e.g. `https://app.example,https://localhost:3000`.
 * @returns The origins, canonical and deduplicated.
 * @throws Error when a value is a wildcard, not `https://`, or more than an origin.
 */
export function parseOrigins(value: string): string[] {
  const origins: string[] = []
  for (const raw of value.split(",")) {
    const origin = raw.trim()
    if (!origin) continue
    if (origin.includes("*")) {
      throw new Error("CORS_ORIGINS must list origins; '*' is not accepted")
    }
    let url: URL
    try {
      url = new URL(origin)
    } catch {
      throw new Error(
        `CORS_ORIGINS must list https:// origins (scheme and host only), got '${origin}'`,
      )
    }
    if (url.protocol !== "https:" || url.href !== `${url.origin}/`) {
      throw new Error(
        `CORS_ORIGINS must list https:// origins (scheme and host only), got '${origin}'`,
      )
    }
    if (!origins.includes(url.origin)) origins.push(url.origin)
  }
  if (origins.length === 0) {
    throw new Error("CORS_ORIGINS must list at least one origin")
  }
  return origins
}

/** The most a request body may carry; an entry is one encrypted blob. */
const MAX_BODY_BYTES = 1_048_576

/** A request body larger than the store reads. */
class RequestTooLarge extends Error {
  constructor() {
    super(`Request body is over ${MAX_BODY_BYTES} bytes`)
  }
}

/** A request the client got wrong; answered with 400 and the reason. */
class BadRequest extends Error {}

const EPOCH_HEADER = "x-store-epoch"

const SYNC_PATHS: ReadonlySet<string> = new Set([
  "/sync",
  "/sync/apply",
  "/sync/state",
])

/** A change that did not name the epoch it was made against. */
class EpochRequired extends Error {
  constructor() {
    super("A change must name the store's epoch in X-Store-Epoch")
  }
}

/**
 * The request's JSON body, or `{}` when empty; bounded, and decoded whole.
 *
 * Past the bound the stream is paused, not destroyed, so the 413 can leave
 * before the socket closes.
 */
async function parseBody(
  req: IncomingMessage,
): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    let received = 0
    let settled = false
    req.on("data", (chunk: Buffer) => {
      if (settled) return
      received += chunk.length
      if (received > MAX_BODY_BYTES) {
        settled = true
        req.pause()
        reject(new RequestTooLarge())
        return
      }
      chunks.push(chunk)
    })
    req.on("end", () => {
      if (settled) return
      settled = true
      const body = Buffer.concat(chunks).toString("utf8")
      let parsed: unknown
      try {
        parsed = body ? JSON.parse(body) : {}
      } catch {
        reject(new BadRequest("Invalid JSON"))
        return
      }
      if (
        parsed === null ||
        typeof parsed !== "object" ||
        Array.isArray(parsed)
      ) {
        reject(new BadRequest("Body must be a JSON object"))
        return
      }
      resolve(parsed as Record<string, unknown>)
    })
    req.on("error", reject)
  })
}

/**
 * The condition a write carries in its headers, or undefined when it has none.
 *
 * `If-None-Match: *` asks that the entry not exist. `If-Match: "<version>"`
 * asks that it be at that version: an entry's entity tag is its version.
 */
function writeCondition(req: IncomingMessage): WriteCondition | undefined {
  const ifMatch = req.headers["if-match"]
  const ifNoneMatch = req.headers["if-none-match"]
  if (ifMatch !== undefined && ifNoneMatch !== undefined) {
    throw new BadRequest("Send If-Match or If-None-Match, not both")
  }
  if (ifNoneMatch !== undefined) {
    if (ifNoneMatch !== "*") {
      throw new BadRequest("If-None-Match must be *")
    }
    return { kind: "absent" }
  }
  if (ifMatch !== undefined) {
    const tag = /^"([1-9][0-9]{0,15})"$/.exec(ifMatch)
    if (tag === null) {
      throw new BadRequest('If-Match must be a version in quotes, e.g. "3"')
    }
    return { kind: "version", version: Number(tag[1]) }
  }
  return undefined
}

/**
 * The epoch a change names in `X-Store-Epoch`.
 *
 * @throws EpochRequired when the request carries none.
 */
function epochOf(req: IncomingMessage): string {
  const epoch = req.headers[EPOCH_HEADER]
  if (typeof epoch !== "string" || !epoch) throw new EpochRequired()
  return epoch
}

/** Bytes from a base64 field, refusing anything but canonical base64. */
function base64Field(value: unknown, name: string): Uint8Array {
  if (typeof value !== "string") {
    throw new BadRequest(`'${name}' must be base64`)
  }
  const bytes = Buffer.from(value, "base64")
  // Lenient decoding accepts what it then cannot reproduce; canonical input does.
  if (bytes.toString("base64") !== value) {
    throw new BadRequest(`'${name}' must be base64`)
  }
  return new Uint8Array(bytes)
}

export interface AppOptions {
  /** Directory of the per-user SQLite databases; created when missing. */
  dataDir: string
  /** Browser origins answered, and allowed to change state; never a wildcard. */
  origins: readonly string[]
}

export interface App {
  /** Answer one request. */
  handle(req: IncomingMessage, res: ServerResponse): Promise<void>
  /** Close every user's database. */
  close(): void
}

/**
 * Build the store's request handler over `dataDir`, answering `origins`.
 *
 * The origins pass through {@link parseOrigins}, so they are held in the
 * form a browser sends and a wildcard is refused: one rule, wherever the
 * list comes from.
 *
 * @throws Error when an origin is a wildcard, not `https://`, or more than an origin.
 */
export function createApp(options: AppOptions): App {
  const origins = parseOrigins(options.origins.join(","))
  if (!fs.existsSync(options.dataDir)) {
    fs.mkdirSync(options.dataDir, { recursive: true })
  }
  const storageInstances = new Map<string, UserStorage>()

  function getStorage(userId: string): UserStorage {
    let storage = storageInstances.get(userId)
    if (storage === undefined) {
      storage = new UserStorage(path.join(options.dataDir, `${userId}.db`))
      storageInstances.set(userId, storage)
    }
    return storage
  }

  /** A key from the path, or null when it is not valid percent-encoding. */
  function keyOf(match: RegExpMatchArray): string | null {
    try {
      return decodeURIComponent(match[1])
    } catch {
      return null
    }
  }

  async function handle(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    const url = new URL(req.url || "/", "https://localhost")
    const pathname = url.pathname
    const method = req.method || "GET"
    // No Origin means no browser page: the agent, curl, another service. The
    // allowlist is a boundary for pages, which CORS exists for; it is not
    // authentication, which the store does not have yet.
    // A browser's no-cors GET from a cross-site page carries no Origin but
    // does carry Sec-Fetch-Site, which no non-browser caller sends. A local
    // page on another port is same-site to a browser and passes this way.
    const origin = req.headers.origin
    const crossSite = req.headers["sec-fetch-site"] === "cross-site"
    const allowed =
      !crossSite && (origin === undefined || origins.includes(origin))
    // Every answer varies on Origin, so a cache never hands one page another's.
    const cors: Record<string, string> = { Vary: "Origin" }
    if (origin !== undefined && allowed) {
      cors["Access-Control-Allow-Origin"] = origin
      cors["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
      cors["Access-Control-Allow-Headers"] =
        "Content-Type, X-User-ID, X-Store-Epoch, If-Match, If-None-Match"
      cors["Access-Control-Expose-Headers"] = "X-Store-Epoch"
    }

    // Every answer from one of the store's paths says which epoch the user's
    // store is at, a refusal included, so a client can tell a reset from any
    // other failure.
    let opened: UserStorage | undefined
    const epochHeader = (): Record<string, string> =>
      opened === undefined ? {} : { "X-Store-Epoch": opened.epoch() }

    function sendJson(
      data: unknown,
      status = 200,
      extra: Record<string, string> = {},
    ): void {
      res.writeHead(status, {
        "Content-Type": "application/json",
        ...cors,
        ...epochHeader(),
        ...extra,
      })
      res.end(JSON.stringify(data))
    }
    function sendError(
      message: string,
      status = 400,
      extra: Record<string, string> = {},
    ): void {
      sendJson({ error: message }, status, extra)
    }

    // A page outside the allowlist gets nothing, reads included: CORS would
    // only hide the answer from a request that still ran, and even a read
    // opens the named user's database.
    if (!allowed) {
      sendError("origin not allowed", 403)
      return
    }
    if (method === "OPTIONS") {
      res.writeHead(204, cors)
      res.end()
      return
    }

    if (pathname === "/health") {
      sendJson({ status: "healthy", users: storageInstances.size })
      return
    }

    // The user id identifies the local user or device. Node joins a repeated
    // header with ", ", which the token shape refuses: a repeated id is no id.
    const header = req.headers["x-user-id"]
    const userId = typeof header === "string" ? header : "default"
    if (!USER_ID.test(userId)) {
      sendError(
        "X-User-ID must be 1 to 128 letters, digits, '.', '_' or '-'",
        400,
      )
      return
    }
    // A path that is not the store's opens nothing.
    const entryMatch = pathname.match(/^\/entries\/(.+)$/)
    if (
      pathname !== "/entries" &&
      entryMatch === null &&
      !SYNC_PATHS.has(pathname)
    ) {
      sendError("Not found", 404)
      return
    }

    try {
      const storage = getStorage(userId)
      opened = storage

      // GET /entries - List all keys
      if (pathname === "/entries" && method === "GET") {
        sendJson({ keys: storage.keys() })
        return
      }

      // GET /entries/:key - Get a specific entry
      if (entryMatch && method === "GET") {
        const key = keyOf(entryMatch)
        if (key === null) {
          sendError("Malformed key")
          return
        }
        const entry = storage.get(key)
        if (entry) {
          sendJson(entry)
        } else {
          sendError("Not found", 404)
        }
        return
      }

      // PUT /entries/:key - Store an entry (client sends pre-encrypted data)
      if (entryMatch && method === "PUT") {
        const key = keyOf(entryMatch)
        if (key === null) {
          sendError("Malformed key")
          return
        }
        const body = await parseBody(req)
        if (typeof body.encrypted_data !== "string" || !body.encrypted_data) {
          sendError("Missing 'encrypted_data' field")
          return
        }
        const result = storage.put(key, body.encrypted_data, {
          epoch: epochOf(req),
          condition: writeCondition(req),
        })
        if (result === null) {
          sendError("The entry is not in the state the request required", 412)
          return
        }
        sendJson(result, 201)
        return
      }

      // DELETE /entries/:key - Delete an entry
      if (entryMatch && method === "DELETE") {
        const key = keyOf(entryMatch)
        if (key === null) {
          sendError("Malformed key")
          return
        }
        const deleted = storage.delete(key, epochOf(req))
        sendJson({ deleted })
        return
      }

      // DELETE /entries - Reset: remove everything and start a new epoch
      if (pathname === "/entries" && method === "DELETE") {
        storage.reset(epochOf(req))
        sendJson({ reset: true })
        return
      }

      // POST /sync - Get CRDT update for sync
      if (pathname === "/sync" && method === "POST") {
        const body = await parseBody(req)
        let update: Uint8Array

        if (body.state_vector) {
          // Get updates since the provided state vector, once it decodes.
          const stateVector = base64Field(body.state_vector, "state_vector")
          try {
            Y.decodeStateVector(stateVector)
          } catch {
            throw new BadRequest("Invalid state vector")
          }
          update = storage.getUpdatesSince(stateVector)
        } else {
          // Get full state: everything since an empty document's state vector.
          update = storage.getUpdatesSince(Y.encodeStateVector(new Y.Doc()))
        }

        sendJson({
          update: Buffer.from(update).toString("base64"),
        })
        return
      }

      // POST /sync/apply - Apply a sync update from another device
      if (pathname === "/sync/apply" && method === "POST") {
        const epoch = epochOf(req)
        const body = await parseBody(req)
        if (!body.update) {
          sendError("Missing 'update' field")
          return
        }
        const updateBytes = base64Field(body.update, "update")
        // Proven on a scratch document first, so a failure to persist a
        // valid update stays the server's error, not the client's.
        try {
          Y.applyUpdate(new Y.Doc(), updateBytes)
        } catch {
          throw new BadRequest("Invalid update")
        }
        storage.applyUpdate(updateBytes, epoch)
        sendJson({ applied: true })
        return
      }

      // GET /sync/state - Get state vector for sync negotiation
      if (pathname === "/sync/state" && method === "GET") {
        const stateVector = storage.getStateVector()
        sendJson({
          state_vector: Buffer.from(stateVector).toString("base64"),
        })
        return
      }

      // Not found
      sendError("Not found", 404)
    } catch (error) {
      if (error instanceof BadRequest) {
        sendError(error.message, 400)
        return
      }
      if (error instanceof EpochRequired) {
        sendError(error.message, 428)
        return
      }
      if (error instanceof StaleEpoch) {
        sendError(error.message, 412)
        return
      }
      if (error instanceof ReservedEntry) {
        sendError(error.message, pathname === "/sync/apply" ? 409 : 403)
        return
      }
      if (error instanceof RequestTooLarge) {
        // The unread body makes keep-alive unsafe: say so, then close.
        sendError(error.message, 413, { Connection: "close" })
        res.once("finish", () => req.destroy())
        return
      }
      // The detail goes to the log; the client learns only that it failed.
      console.error("Request error:", error)
      if (res.headersSent) {
        res.destroy()
      } else {
        sendError("Internal error", 500)
      }
    }
  }

  function close(): void {
    for (const [userId, storage] of storageInstances) {
      console.log(`Closing storage for user: ${userId}`)
      storage.close()
    }
    storageInstances.clear()
  }

  return { handle, close }
}
