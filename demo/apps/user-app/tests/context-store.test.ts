import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Argon2id } from "../src/argon2";
import {
  StoreResetError,
  StoreUnreachableError,
  createLockedContextStore,
  openContextStore,
} from "../src/context-store";
import { HEADER_KEY, VaultOldFormatError, VaultOpenError } from "../src/crypto";

const USER = "demo-user";

// A stand-in for the slow derivation: these tests are about the store, not the key.
// It only has to give a different key for a different password or salt.
const fastDerivation: Argon2id = async ({ password, salt }) => {
  const key = new Uint8Array(32);
  [...password, ...salt].forEach((byte, index) => {
    key[index % 32] = (key[index % 32] * 31 + byte + index) % 256;
  });
  return key;
};

/** The store's entry routes, with its conditional write, epoch and reset. */
class FakeStore {
  entries = new Map<string, { data: string; version: number }>();
  epoch = 1;
  requests: { method: string; key: string; headers: Headers }[] = [];
  /** Runs once before the next conditional create is answered, as another device would. */
  beforeCreate: (() => void) | null = null;

  fetch = async (input: string | URL | Request, init: RequestInit = {}): Promise<Response> => {
    const url = new URL(String(input));
    const method = init.method ?? "GET";
    const headers = new Headers(init.headers);
    const json = (body: unknown, status = 200) =>
      new Response(JSON.stringify(body), {
        status,
        headers: { "Content-Type": "application/json", "X-Store-Epoch": String(this.epoch) },
      });
    const key = decodeURIComponent(url.pathname.replace(/^\/entries\/?/, ""));
    this.requests.push({ method, key, headers });
    if (method !== "GET" && headers.get("X-Store-Epoch") !== String(this.epoch)) {
      return json({ error: "reset" }, 412);
    }
    if (url.pathname === "/entries") {
      if (method === "DELETE") {
        this.entries.clear();
        this.epoch += 1;
        return json({ reset: true });
      }
      return json({ keys: [...this.entries.keys()] });
    }
    if (method === "PUT") {
      if (headers.get("If-None-Match") === "*") {
        this.beforeCreate?.();
        this.beforeCreate = null;
        if (this.entries.has(key)) return json({ error: "precondition failed" }, 412);
      }
      const version = (this.entries.get(key)?.version ?? 0) + 1;
      const data = (JSON.parse(String(init.body)) as { encrypted_data: string }).encrypted_data;
      this.entries.set(key, { data, version });
      return json({ key, encrypted_data: data, created_at: "t", updated_at: "t", version }, 201);
    }
    if (method === "DELETE") {
      return json({ deleted: this.entries.delete(key) });
    }
    const entry = this.entries.get(key);
    if (!entry) return json({ error: "Not found" }, 404);
    return json({ key, encrypted_data: entry.data, created_at: "t", updated_at: "t", version: entry.version });
  };
}

describe("openContextStore", () => {
  let store: FakeStore;

  beforeEach(() => {
    store = new FakeStore();
    vi.stubGlobal("fetch", store.fetch);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("creates the vault on first use, on the condition that none exists", async () => {
    const client = await openContextStore(USER, "a password", fastDerivation);
    const create = store.requests.find((r) => r.method === "PUT");
    expect(create?.key).toBe(HEADER_KEY);
    expect(create?.headers.get("If-None-Match")).toBe("*");
    expect(store.entries.has(HEADER_KEY)).toBe(true);

    await client.put("personal/age", { age: 42 });
    const stored = JSON.parse(store.entries.get("personal/age")?.data ?? "{}");
    expect(Object.keys(stored).sort()).toEqual(["authTag", "ciphertext", "iv", "v"]);
    expect((await client.get<{ age: number }>("personal/age"))?.data).toEqual({ age: 42 });
    expect(await client.get("personal/missing")).toBeNull();
  });

  it("reopens the vault with its password and leaves the header as it was", async () => {
    const first = await openContextStore(USER, "a password", fastDerivation);
    await first.put("personal/age", { age: 42 });
    const header = store.entries.get(HEADER_KEY);

    const second = await openContextStore(USER, "a password", fastDerivation);
    expect((await second.get<{ age: number }>("personal/age"))?.data).toEqual({ age: 42 });
    expect(store.entries.get(HEADER_KEY)).toEqual(header);
  });

  it("refuses a wrong password and leaves the header as it was", async () => {
    await openContextStore(USER, "a password", fastDerivation);
    const header = store.entries.get(HEADER_KEY);
    await expect(openContextStore(USER, "another", fastDerivation)).rejects.toThrow(VaultOpenError);
    expect(store.entries.get(HEADER_KEY)).toEqual(header);
  });

  it("opens the vault another device created first", async () => {
    const other = new FakeStore();
    vi.stubGlobal("fetch", other.fetch);
    const theirs = await openContextStore(USER, "a password", fastDerivation);
    await theirs.put("personal/age", { age: 42 });
    vi.stubGlobal("fetch", store.fetch);

    store.beforeCreate = () => {
      for (const [key, entry] of other.entries) store.entries.set(key, entry);
    };
    const ours = await openContextStore(USER, "a password", fastDerivation);
    expect(store.entries.get(HEADER_KEY)).toEqual(other.entries.get(HEADER_KEY));
    expect((await ours.get<{ age: number }>("personal/age"))?.data).toEqual({ age: 42 });
  });

  it("names a version 1 entry as the old format", async () => {
    store.entries.set("personal/age", {
      data: JSON.stringify({ ciphertext: "AAEC", iv: "AAEC", authTag: "AAEC", salt: "AAEC" }),
      version: 1,
    });
    const client = await openContextStore(USER, "a password", fastDerivation);
    await expect(client.get("personal/age")).rejects.toThrow(VaultOldFormatError);
  });

  it("reports a store that gives no answer as unreachable", async () => {
    vi.stubGlobal("fetch", async () => {
      throw new TypeError("Load failed");
    });
    await expect(openContextStore(USER, "a password", fastDerivation)).rejects.toThrow(
      StoreUnreachableError,
    );
  });

  it("reports a store that answers with an error", async () => {
    vi.stubGlobal("fetch", async () => new Response("{}", { status: 500 }));
    await expect(openContextStore(USER, "a password", fastDerivation)).rejects.toThrow("HTTP 500");
  });
});

describe("a locked client", () => {
  let store: FakeStore;

  beforeEach(() => {
    store = new FakeStore();
    vi.stubGlobal("fetch", store.fetch);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("lists and resets but does not read or write", async () => {
    const unlocked = await openContextStore(USER, "a password", fastDerivation);
    await unlocked.put("personal/age", { age: 42 });
    const locked = await createLockedContextStore(USER);
    expect((await locked.listKeys()).sort()).toEqual([HEADER_KEY, "personal/age"]);
    await expect(locked.put("k", 1)).rejects.toThrow("locked");

    await locked.reset();
    expect(await locked.listKeys()).toEqual([]);
    expect(store.requests.filter((r) => r.method === "DELETE").map((r) => r.key)).toEqual([""]);
  });
});

describe("a client that opened the vault before a reset", () => {
  let store: FakeStore;

  beforeEach(() => {
    store = new FakeStore();
    vi.stubGlobal("fetch", store.fetch);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("is refused when it writes or deletes, and the new vault keeps its entries", async () => {
    const stale = await openContextStore(USER, "a password", fastDerivation);
    await stale.put("personal/age", { age: 42 });

    await (await createLockedContextStore(USER)).reset();
    const fresh = await openContextStore(USER, "another", fastDerivation);
    await fresh.put("personal/age", { age: 7 });

    await expect(stale.put("personal/age", { age: 99 })).rejects.toThrow(StoreResetError);
    await expect(stale.delete("personal/age")).rejects.toThrow(StoreResetError);
    await expect(stale.get("personal/age")).rejects.toThrow(StoreResetError);
    await expect(stale.listKeys()).rejects.toThrow(StoreResetError);
    expect((await fresh.get<{ age: number }>("personal/age"))?.data).toEqual({ age: 7 });
  });

  it("tells its listener once, whichever change is refused first", async () => {
    const stale = await openContextStore(USER, "a password", fastDerivation);
    const told = vi.fn();
    stale.onReset(told);
    await stale.put("personal/age", { age: 42 });
    expect(told).not.toHaveBeenCalled();

    await (await createLockedContextStore(USER)).reset();
    await expect(stale.delete("personal/age")).rejects.toThrow(StoreResetError);
    await expect(stale.put("personal/age", { age: 99 })).rejects.toThrow(StoreResetError);
    expect(told).toHaveBeenCalledTimes(1);
  });

  it("rejects a write the store accepted before the reset once the reset is known", async () => {
    const stale = await openContextStore(USER, "a password", fastDerivation);
    // The store answers the write at once, and the answer reaches the client late.
    let deliver = () => {};
    const held = new Promise<void>((resolve) => {
      deliver = resolve;
    });
    vi.stubGlobal("fetch", async (input: string | URL | Request, init: RequestInit = {}) => {
      const answer = await store.fetch(input, init);
      if (init.method === "PUT") await held;
      return answer;
    });
    const write = stale.put("identity/authorizations/a", { record: 1 });
    const outcome = write.then(
      () => "stored",
      (err: unknown) => err,
    );
    await vi.waitFor(() => expect(store.entries.has("identity/authorizations/a")).toBe(true));

    await (await createLockedContextStore(USER)).reset();
    await expect(stale.listKeys()).rejects.toThrow(StoreResetError);
    deliver();

    expect(await outcome).toBeInstanceOf(StoreResetError);
    await expect(stale.listKeys()).rejects.toThrow(StoreResetError);
  });

  it("rejects a read whose error was still being read when the reset became known", async () => {
    const stale = await openContextStore(USER, "a password", fastDerivation);
    let deliver = () => {};
    const held = new Promise<void>((resolve) => {
      deliver = resolve;
    });
    const epoch = String(store.epoch);
    vi.stubGlobal("fetch", async (input: string | URL | Request, init: RequestInit = {}) => {
      if (!String(input).endsWith("/entries/slow")) return store.fetch(input, init);
      // A 404 from before the reset, whose body arrives after it.
      const answer = new Response(null, { status: 404, headers: { "X-Store-Epoch": epoch } });
      answer.json = async () => {
        await held;
        return { error: "Not found" };
      };
      return answer;
    });
    const outcome = stale.get("slow").then(
      (value) => value,
      (err: unknown) => err,
    );

    await (await createLockedContextStore(USER)).reset();
    await expect(stale.listKeys()).rejects.toThrow(StoreResetError);
    deliver();

    expect(await outcome).toBeInstanceOf(StoreResetError);
  });

  it("reports a refused condition in the same epoch as an ordinary error", async () => {
    const client = await openContextStore(USER, "a password", fastDerivation);
    vi.stubGlobal(
      "fetch",
      async () =>
        new Response(JSON.stringify({ error: "precondition failed" }), {
          status: 412,
          headers: { "X-Store-Epoch": String(store.epoch) },
        }),
    );
    const failure = await client.put("k", 1).catch((err: unknown) => err);
    expect(failure).not.toBeInstanceOf(StoreResetError);
    expect(failure).toMatchObject({ status: 412 });
  });

  it("refuses a store that does not report its epoch", async () => {
    vi.stubGlobal("fetch", async () => new Response(JSON.stringify({ error: "Not found" }), { status: 404 }));
    await expect(openContextStore(USER, "a password", fastDerivation)).rejects.toThrow("epoch");
  });
});
