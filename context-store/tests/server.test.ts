/**
 * The store's request handling, driven over TLS the way a client reaches it:
 * certificates from the stack's own script, a server on an ephemeral loopback
 * port, and requests that trust the CA.
 */

import { execFileSync } from "node:child_process"
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  writeFileSync,
} from "node:fs"
import type { IncomingHttpHeaders } from "node:http"
import * as https from "node:https"
import { tmpdir } from "node:os"
import * as path from "node:path"
import * as tls from "node:tls"
import { fileURLToPath } from "node:url"
import Database from "better-sqlite3"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import * as Y from "yjs"
import { type App, createApp, parseOrigins } from "../src/app.js"
import { tlsOptions } from "../src/tls.js"

const CERTS_SH = fileURLToPath(
  new URL("../../infra/scripts/certs.sh", import.meta.url),
)
const ALLOWED = "https://app.test"
const FOREIGN = "https://evil.test"

function hasTools(): boolean {
  try {
    execFileSync("bash", ["-c", "command -v openssl"], { stdio: "ignore" })
    return existsSync(CERTS_SH)
  } catch {
    console.warn(
      "openssl, bash or infra/scripts/certs.sh missing; skipping the TLS suite",
    )
    return false
  }
}

interface Reply {
  status: number
  headers: IncomingHttpHeaders
  body: string
}

describe("parseOrigins", () => {
  it("returns each origin in the browser's form", () => {
    expect(
      parseOrigins(
        "https://LocalHost:4501/, https://App.Example:443,https://[::1]:3000",
      ),
    ).toEqual([
      "https://localhost:4501",
      "https://app.example",
      "https://[::1]:3000",
    ])
  })

  it("refuses an allowlist with nothing on it", () => {
    expect(() => parseOrigins(" , ")).toThrow(/at least one/)
  })

  it("refuses a wildcard, plain HTTP, and more than an origin", () => {
    for (const bad of [
      "*",
      "https://*.example",
      "http://localhost:4501",
      "https://app.test/page",
      "https://u@app.test",
    ]) {
      expect(() => parseOrigins(bad)).toThrow(/origins/)
    }
  })
})

describe.skipIf(!hasTools())("the store over TLS", () => {
  let app: App
  let server: https.Server
  let ca: Buffer
  let port: number
  let dataDir: string

  function request(
    method: string,
    pathname: string,
    headers: Record<string, string> = {},
    body?: string,
  ): Promise<Reply> {
    return new Promise((resolve, reject) => {
      const req = https.request(
        { host: "127.0.0.1", port, method, path: pathname, headers, ca },
        (res) => {
          let data = ""
          res.on("data", (chunk) => {
            data += chunk
          })
          res.on("end", () =>
            resolve({
              status: res.statusCode ?? 0,
              headers: res.headers,
              body: data,
            }),
          )
        },
      )
      req.on("error", reject)
      req.end(body)
    })
  }

  /** The epoch the store reports for a user, as every answer about them does. */
  async function epochOf(user: Record<string, string> = {}): Promise<string> {
    const reply = await request("GET", "/entries", user)
    return reply.headers["x-store-epoch"] as string
  }

  beforeAll(async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "store-tls-"))
    execFileSync("bash", [CERTS_SH, dir, "context-store"], { stdio: "ignore" })
    ca = readFileSync(path.join(dir, "ca.crt"))
    dataDir = path.join(dir, "data")
    // Given in a form a browser never sends; the factory keeps the browser's.
    app = createApp({ dataDir, origins: ["https://App.Test/"] })
    server = https.createServer(
      tlsOptions(
        readFileSync(path.join(dir, "context-store.crt")),
        readFileSync(path.join(dir, "context-store.key")),
      ),
      (req, res) => void app.handle(req, res),
    )
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
    const address = server.address()
    if (address === null || typeof address === "string")
      throw new Error("no port")
    port = address.port
  })

  afterAll(async () => {
    app.close()
    await new Promise<void>((resolve) => server.close(() => resolve()))
  })

  /** Whether a TLS client with these settings completes a handshake with the store. */
  function connects(settings: tls.ConnectionOptions): Promise<boolean> {
    return new Promise((resolve) => {
      const socket = tls.connect({ host: "127.0.0.1", port, ca, ...settings })
      socket.once("secureConnect", () => {
        socket.destroy()
        resolve(true)
      })
      socket.once("error", () => resolve(false))
    })
  }

  it("accepts a client that offers a paired key exchange", async () => {
    for (const ecdhCurve of [
      "SecP384r1MLKEM1024",
      "X25519MLKEM768",
      "SecP256r1MLKEM768",
    ]) {
      expect(await connects({ ecdhCurve }), ecdhCurve).toBe(true)
    }
  })

  it("refuses a client that offers only a classical key exchange", async () => {
    for (const ecdhCurve of ["X25519", "secp384r1", "X25519:prime256v1"]) {
      expect(await connects({ ecdhCurve }), ecdhCurve).toBe(false)
    }
  })

  it("refuses a client that speaks only TLS 1.2", async () => {
    expect(await connects({ maxVersion: "TLSv1.2" })).toBe(false)
  })
  it("answers an allowed origin with CORS headers for it alone", async () => {
    const reply = await request("GET", "/entries", { Origin: ALLOWED })
    expect(reply.status).toBe(200)
    expect(reply.headers["access-control-allow-origin"]).toBe(ALLOWED)
    expect(reply.headers.vary).toBe("Origin")
  })

  it("refuses a foreign origin's read, change and preflight alike", async () => {
    const read = await request("GET", "/entries", {
      Origin: FOREIGN,
      "X-User-ID": "ghost",
    })
    expect(read.status).toBe(403)
    expect(read.headers["access-control-allow-origin"]).toBeUndefined()
    expect(read.headers.vary).toBe("Origin")
    const put = await request(
      "PUT",
      "/entries/secret",
      { Origin: FOREIGN, "Content-Type": "application/json" },
      JSON.stringify({ encrypted_data: "x" }),
    )
    expect(put.status).toBe(403)
    const preflight = await request("OPTIONS", "/entries/secret", {
      Origin: FOREIGN,
    })
    expect(preflight.status).toBe(403)
    const listing = await request("GET", "/entries")
    expect(JSON.parse(listing.body)).toEqual({ keys: [] })
    expect(existsSync(path.join(dataDir, "ghost.db"))).toBe(false)
  })

  it("opens no database for an unknown path, and none for a nameless user", async () => {
    const unknown = await request("GET", "/nope", { "X-User-ID": "stranger" })
    expect(unknown.status).toBe(404)
    expect(existsSync(path.join(dataDir, "stranger.db"))).toBe(false)
    const twice = await request("GET", "/entries", {
      "x-user-id": ["a", "b"] as unknown as string,
    })
    expect(twice.status).toBe(400)
  })

  it("answers a malformed key, a body that is not an entry, and an oversized body", async () => {
    const epoch = { "X-Store-Epoch": await epochOf() }
    const malformed = await request("GET", "/entries/%E0%A4%A", {})
    expect(malformed.status).toBe(400)
    const notAnEntry = await request(
      "PUT",
      "/entries/k",
      epoch,
      JSON.stringify({ encrypted_data: 42 }),
    )
    expect(notAnEntry.status).toBe(400)
    const oversized = await request(
      "PUT",
      "/entries/k",
      { "Content-Type": "application/json", ...epoch },
      JSON.stringify({ encrypted_data: "x".repeat(1_100_000) }),
    )
    expect(oversized.status).toBe(413)
    expect(oversized.headers.connection).toBe("close")
    const badJson = await request("PUT", "/entries/k", epoch, "{not json")
    expect(badJson.status).toBe(400)
    const badUpdate = await request(
      "POST",
      "/sync/apply",
      epoch,
      JSON.stringify({ update: "Zm9vYmFy" }),
    )
    expect(badUpdate.status).toBe(400)
    const notBase64 = await request(
      "POST",
      "/sync/apply",
      epoch,
      JSON.stringify({ update: "not base64!" }),
    )
    expect(notBase64.status).toBe(400)
    const badVector = await request(
      "POST",
      "/sync",
      {},
      JSON.stringify({ state_vector: "Zm9vYmFy" }),
    )
    expect(badVector.status).toBe(400)
    const notAnObject = await request("PUT", "/entries/k", epoch, "null")
    expect(notAnObject.status).toBe(400)
    const notCanonical = await request(
      "POST",
      "/sync",
      {},
      JSON.stringify({ state_vector: "AB==" }),
    )
    expect(notCanonical.status).toBe(400)
    const fullSync = await request("POST", "/sync", {}, "{}")
    expect(fullSync.status).toBe(200)
    expect(typeof JSON.parse(fullSync.body).update).toBe("string")
    const crossSite = await request("GET", "/entries", {
      "Sec-Fetch-Site": "cross-site",
    })
    expect(crossSite.status).toBe(403)
    const sameSite = await request("GET", "/entries", {
      "Sec-Fetch-Site": "same-site",
    })
    expect(sameSite.status).toBe(200)
  })

  it("lets an allowed origin and a request with no origin change state", async () => {
    const epoch = { "X-Store-Epoch": await epochOf() }
    const preflight = await request("OPTIONS", "/entries/a", {
      Origin: ALLOWED,
    })
    expect(preflight.status).toBe(204)
    expect(preflight.headers["access-control-allow-origin"]).toBe(ALLOWED)
    const fromPage = await request(
      "PUT",
      "/entries/a",
      { Origin: ALLOWED, ...epoch },
      JSON.stringify({ encrypted_data: "x" }),
    )
    expect(fromPage.status).toBe(201)
    const fromAgent = await request(
      "PUT",
      "/entries/b",
      epoch,
      JSON.stringify({ encrypted_data: "y" }),
    )
    expect(fromAgent.status).toBe(201)
    const listing = await request("GET", "/entries")
    expect(JSON.parse(listing.body).keys.sort()).toEqual(["a", "b"])
  })

  it("writes an entry only while a condition on it holds", async () => {
    const user = { "X-User-ID": "conditional" }
    const epoch = { "X-Store-Epoch": await epochOf(user) }
    const put = (headers: Record<string, string>, data: string) =>
      request(
        "PUT",
        "/entries/.vault%2Fheader",
        { ...user, ...epoch, ...headers },
        JSON.stringify({ encrypted_data: data }),
      )
    const stored = async () =>
      JSON.parse(
        (await request("GET", "/entries/.vault%2Fheader", user)).body,
      ) as { encrypted_data: string; version: number }

    const created = await put({ "If-None-Match": "*" }, "first")
    expect(created.status).toBe(201)
    const createdAgain = await put({ "If-None-Match": "*" }, "second")
    expect(createdAgain.status).toBe(412)
    expect(await stored()).toMatchObject({
      encrypted_data: "first",
      version: 1,
    })

    const stale = await put({ "If-Match": '"7"' }, "third")
    expect(stale.status).toBe(412)
    const current = await put({ "If-Match": '"1"' }, "third")
    expect(current.status).toBe(201)
    expect(await stored()).toMatchObject({
      encrypted_data: "third",
      version: 2,
    })

    const missing = await request(
      "PUT",
      "/entries/absent",
      { ...user, ...epoch, "If-Match": '"1"' },
      JSON.stringify({ encrypted_data: "x" }),
    )
    expect(missing.status).toBe(412)
    const listing = await request("GET", "/entries", user)
    expect(JSON.parse(listing.body).keys).toEqual([".vault/header"])

    for (const bad of [
      { "If-Match": "1" },
      { "If-Match": "*" },
      { "If-Match": '"one"' },
      { "If-None-Match": '"1"' },
      { "If-Match": '"1"', "If-None-Match": "*" },
    ]) {
      expect((await put(bad, "fourth")).status).toBe(400)
    }
    expect(await stored()).toMatchObject({
      encrypted_data: "third",
      version: 2,
    })

    const preflight = await request("OPTIONS", "/entries/a", {
      Origin: ALLOWED,
    })
    expect(preflight.headers["access-control-allow-headers"]).toContain(
      "If-Match, If-None-Match",
    )
  })

  it("refuses a write from a client that read the store before a reset", async () => {
    const user = { "X-User-ID": "resettable" }
    const put = (key: string, headers: Record<string, string>, data: string) =>
      request(
        "PUT",
        `/entries/${encodeURIComponent(key)}`,
        { ...user, ...headers },
        JSON.stringify({ encrypted_data: data }),
      )
    const before = await epochOf(user)
    const old = { "X-Store-Epoch": before }
    expect(
      (await put(".vault/header", { ...old, "If-None-Match": "*" }, "h1"))
        .status,
    ).toBe(201)
    expect((await put("k", old, "v1")).status).toBe(201)

    const reset = await request("DELETE", "/entries", { ...user, ...old })
    expect(reset.status).toBe(200)
    const after = reset.headers["x-store-epoch"] as string
    expect(after).not.toBe(before)
    expect(await epochOf(user)).toBe(after)
    const emptied = await request("GET", "/entries", user)
    expect(JSON.parse(emptied.body).keys).toEqual([])

    const current = { "X-Store-Epoch": after }
    expect(
      (await put(".vault/header", { ...current, "If-None-Match": "*" }, "h2"))
        .status,
    ).toBe(201)
    expect((await put("k", current, "v2")).status).toBe(201)

    const staleWrite = await put("k", old, "stale")
    expect(staleWrite.status).toBe(412)
    expect(staleWrite.headers["x-store-epoch"]).toBe(after)
    // The new header is at version 1 again, which the old client also read.
    const staleHeader = await put(
      ".vault/header",
      { ...old, "If-Match": '"1"' },
      "stale",
    )
    expect(staleHeader.status).toBe(412)
    const staleDelete = await request("DELETE", "/entries/k", {
      ...user,
      ...old,
    })
    expect(staleDelete.status).toBe(412)
    const staleReset = await request("DELETE", "/entries", { ...user, ...old })
    expect(staleReset.status).toBe(412)

    const stored = async (key: string) =>
      JSON.parse(
        (await request("GET", `/entries/${encodeURIComponent(key)}`, user))
          .body,
      ).encrypted_data
    expect(await stored("k")).toBe("v2")
    expect(await stored(".vault/header")).toBe("h2")
  })

  it("requires the store's epoch on every change, and keeps a reserved entry until a reset", async () => {
    const user = { "X-User-ID": "guarded" }
    const current = { "X-Store-Epoch": await epochOf(user) }
    const body = JSON.stringify({ encrypted_data: "x" })
    expect(
      (
        await request(
          "PUT",
          "/entries/.vault%2Fheader",
          { ...user, ...current },
          body,
        )
      ).status,
    ).toBe(201)

    expect((await request("PUT", "/entries/k", user, body)).status).toBe(428)
    expect((await request("DELETE", "/entries/k", user)).status).toBe(428)
    expect((await request("DELETE", "/entries", user)).status).toBe(428)
    expect(
      (
        await request(
          "POST",
          "/sync/apply",
          user,
          JSON.stringify({ update: "AAA=" }),
        )
      ).status,
    ).toBe(428)

    const reserved = await request("DELETE", "/entries/.vault%2Fheader", {
      ...user,
      ...current,
    })
    expect(reserved.status).toBe(403)
    const listing = await request("GET", "/entries", user)
    expect(JSON.parse(listing.body).keys).toEqual([".vault/header"])

    const preflight = await request("OPTIONS", "/entries/a", {
      Origin: ALLOWED,
    })
    expect(preflight.headers["access-control-allow-headers"]).toContain(
      "X-Store-Epoch",
    )
    const fromPage = await request("GET", "/entries", {
      ...user,
      Origin: ALLOWED,
    })
    expect(fromPage.headers["access-control-expose-headers"]).toBe(
      "X-Store-Epoch",
    )
  })

  it("applies a device's update only when it leaves a reserved entry as it is", async () => {
    const user = { "X-User-ID": "syncing" }
    const current = { "X-Store-Epoch": await epochOf(user) }
    const header = await request(
      "PUT",
      "/entries/.vault%2Fheader",
      { ...user, ...current, "If-None-Match": "*" },
      JSON.stringify({ encrypted_data: "mine" }),
    )
    expect(header.status).toBe(201)

    /** An update from a device that holds the store's state and then sets `key`. */
    const updateSetting = async (key: string, data: string, version = 9) => {
      const full = await request("POST", "/sync", user, "{}")
      const device = new Y.Doc()
      Y.applyUpdate(
        device,
        new Uint8Array(Buffer.from(JSON.parse(full.body).update, "base64")),
      )
      device.getMap("entries").set(key, {
        encrypted_data: data,
        updated_at: new Date().toISOString(),
        version,
      })
      return JSON.stringify({
        update: Buffer.from(Y.encodeStateAsUpdate(device)).toString("base64"),
      })
    }
    const apply = (headers: Record<string, string>, body: string) =>
      request("POST", "/sync/apply", { ...user, ...headers }, body)
    const stored = async (key: string) =>
      request("GET", `/entries/${encodeURIComponent(key)}`, user)

    const replacing = await apply(
      current,
      await updateSetting(".vault/header", "theirs"),
    )
    expect(replacing.status).toBe(409)
    expect(JSON.parse((await stored(".vault/header")).body)).toMatchObject({
      encrypted_data: "mine",
      version: 1,
    })

    // The same data under a later version would still move the entry's version.
    const renumbering = await apply(
      current,
      await updateSetting(".vault/header", "mine"),
    )
    expect(renumbering.status).toBe(409)
    expect(JSON.parse((await stored(".vault/header")).body).version).toBe(1)

    const stale = await apply(
      { "X-Store-Epoch": "0".repeat(32) },
      await updateSetting("k", "v"),
    )
    expect(stale.status).toBe(412)
    expect((await stored("k")).status).toBe(404)

    const harmless = await apply(current, await updateSetting("k", "v"))
    expect(harmless.status).toBe(200)
    expect(JSON.parse((await stored("k")).body).encrypted_data).toBe("v")
    expect(
      JSON.parse((await stored(".vault/header")).body).encrypted_data,
    ).toBe("mine")
  })

  it("applies a device's update when a reserved entry is missing from the sync state", async () => {
    // A store that stopped after saving the header and before saving its sync state.
    mkdirSync(dataDir, { recursive: true })
    const db = new Database(path.join(dataDir, "interrupted.db"))
    db.exec(`
      CREATE TABLE entries (
        key TEXT PRIMARY KEY,
        encrypted_data TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        version INTEGER NOT NULL
      );
      INSERT INTO entries VALUES ('.vault/header', 'mine', 't', 't', 1);
    `)
    db.close()
    const user = { "X-User-ID": "interrupted" }
    const current = { "X-Store-Epoch": await epochOf(user) }
    const updateSetting = (key: string) => {
      const device = new Y.Doc()
      device.getMap("entries").set(key, {
        encrypted_data: "theirs",
        updated_at: "t",
        version: 9,
      })
      return JSON.stringify({
        update: Buffer.from(Y.encodeStateAsUpdate(device)).toString("base64"),
      })
    }
    const apply = (key: string) =>
      request(
        "POST",
        "/sync/apply",
        { ...user, ...current },
        updateSetting(key),
      )
    const stored = async (key: string) =>
      JSON.parse(
        (await request("GET", `/entries/${encodeURIComponent(key)}`, user))
          .body,
      ).encrypted_data

    expect((await apply("k")).status).toBe(200)
    expect(await stored("k")).toBe("theirs")
    expect((await apply(".vault/header")).status).toBe(409)
    expect(await stored(".vault/header")).toBe("mine")
  })

  it("names the epoch when it refuses a malformed request about a user's store", async () => {
    const user = { "X-User-ID": "validated" }
    const epoch = await epochOf(user)
    const current = { ...user, "X-Store-Epoch": epoch }
    for (const refused of [
      await request("PUT", "/entries/k", current, "{}"),
      await request("PUT", "/entries/k", current, "{not json"),
      await request("GET", "/entries/%E0%A4%A", user),
      await request("POST", "/sync/apply", current, "{}"),
      await request(
        "POST",
        "/sync",
        user,
        JSON.stringify({ state_vector: "Zm9vYmFy" }),
      ),
    ]) {
      expect(refused.status).toBe(400)
      expect(refused.headers["x-store-epoch"]).toBe(epoch)
    }
  })

  it("answers an allowed page with an error it can read when a user's store does not open", async () => {
    mkdirSync(dataDir, { recursive: true })
    writeFileSync(path.join(dataDir, "damaged.db"), "not a database")
    const reply = await request("GET", "/entries", {
      "X-User-ID": "damaged",
      Origin: ALLOWED,
    })
    expect(reply.status).toBe(500)
    expect(reply.headers["access-control-allow-origin"]).toBe(ALLOWED)
    expect(JSON.parse(reply.body)).toHaveProperty("error")
  })

  it("never takes a wildcard, nor an origin that is not https://", () => {
    expect(() => createApp({ dataDir: tmpdir(), origins: ["*"] })).toThrow(
      /'\*'/,
    )
    expect(() =>
      createApp({ dataDir: tmpdir(), origins: ["http://app.test"] }),
    ).toThrow(/https:\/\//)
  })
})
