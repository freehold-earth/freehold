import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it, vi } from "vitest";
import type { Argon2id } from "../src/argon2";
import {
  HEADER_KEY,
  VaultFormatError,
  VaultOldFormatError,
  VaultOpenError,
  createVault,
  decryptEntry,
  encryptEntry,
  openVault,
} from "../src/crypto";

const vectors = JSON.parse(
  readFileSync(
    new URL("../../../../docs/architecture/vault-test-vectors.json", import.meta.url),
    "utf8",
  ),
);
const header = JSON.stringify(vectors.header);

const WASM = fileURLToPath(new URL("../public/argon2/argon2.wasm", import.meta.url));
const WASM_EXEC = fileURLToPath(new URL("../public/argon2/wasm_exec.js", import.meta.url));
const built = existsSync(WASM) && existsSync(WASM_EXEC);
if (!built) {
  console.warn('public/argon2 is not built (run "make argon2-wasm"); skipping the vault suite');
}

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");

/** The vector header with one change applied to a copy of it. */
function alteredHeader(change: (header: typeof vectors.header) => void): string {
  const copy = structuredClone(vectors.header);
  change(copy);
  return JSON.stringify(copy);
}

describe.skipIf(!built)("the vault format, with the program the browser runs", () => {
  // The same program and loader the worker uses, run in this process.
  let argon2id: Argon2id;

  beforeAll(async () => {
    await import(WASM_EXEC);
    const { Go } = globalThis as unknown as {
      Go: new () => { importObject: WebAssembly.Imports; run(instance: WebAssembly.Instance): Promise<void> };
    };
    const go = new Go();
    const { instance } = await WebAssembly.instantiate(readFileSync(WASM), go.importObject);
    void go.run(instance);
    const derive = (globalThis as unknown as { freeholdArgon2id: (...args: unknown[]) => Uint8Array | string })
      .freeholdArgon2id;
    argon2id = async ({ password, salt, passes, memoryKiB, lanes }) => {
      const key = derive(password, salt, passes, memoryKiB, lanes);
      if (typeof key === "string") throw new Error(key);
      return key;
    };
  });

  it("derives the vector's password key", async () => {
    const key = await argon2id({
      password: new TextEncoder().encode(vectors.password.normalize("NFC")),
      salt: Buffer.from(vectors.header.kdf.salt, "base64"),
      passes: vectors.header.kdf.passes,
      memoryKiB: vectors.header.kdf.memoryKiB,
      lanes: vectors.header.kdf.lanes,
    });
    expect(hex(key)).toBe(vectors.passwordKey);
  });

  it("opens the vector header and decrypts every vector entry", async () => {
    const entryKey = await openVault(header, vectors.password, argon2id);
    expect(vectors.entries.length).toBeGreaterThan(0);
    for (const { key, plaintext, entry } of vectors.entries) {
      expect(await decryptEntry(JSON.stringify(entry), entryKey, key)).toBe(plaintext);
    }
  });

  it("opens the header with the password in another Unicode form", async () => {
    const composed = vectors.password.normalize("NFC");
    expect(composed).not.toBe(vectors.password);
    const entryKey = await openVault(header, composed, argon2id);
    const { key, plaintext, entry } = vectors.entries[0];
    expect(await decryptEntry(JSON.stringify(entry), entryKey, key)).toBe(plaintext);
  });

  it("creates a vault that reopens with its password and no other", async () => {
    const created = await createVault("a password", argon2id);
    expect(JSON.parse(created.header).kdf).toMatchObject({
      name: "argon2id",
      version: 19,
      memoryKiB: 65536,
      passes: 3,
      lanes: 4,
    });
    const stored = await encryptEntry('{"age":42}', created.entryKey, "personal/age");
    const reopened = await openVault(created.header, "a password", argon2id);
    expect(await decryptEntry(stored, reopened, "personal/age")).toBe('{"age":42}');
    await expect(openVault(created.header, "another", argon2id)).rejects.toThrow(VaultOpenError);
  });

  it("keeps the entry key where the page cannot read it back", async () => {
    const { entryKey } = await createVault("a password", argon2id);
    expect(entryKey.extractable).toBe(false);
  });

  it("does not open a header whose settings or salt were altered", async () => {
    const altered = [
      alteredHeader((h) => {
        h.kdf.passes = 4;
      }),
      alteredHeader((h) => {
        h.kdf.salt = Buffer.alloc(16, 1).toString("base64");
      }),
    ];
    for (const serialized of altered) {
      await expect(openVault(serialized, vectors.password, argon2id)).rejects.toThrow(
        VaultOpenError,
      );
    }
  });
});

describe("a vault header that is refused before any derivation", () => {
  const neverCalled = vi.fn<Argon2id>();

  it("has settings out of bounds", async () => {
    const outOfBounds = [
      alteredHeader((h) => {
        h.kdf.memoryKiB = 4 * 1048576;
      }),
      alteredHeader((h) => {
        h.kdf.memoryKiB = 1024;
      }),
      alteredHeader((h) => {
        h.kdf.passes = 1;
      }),
      alteredHeader((h) => {
        h.kdf.passes = 1000;
      }),
      alteredHeader((h) => {
        h.kdf.lanes = 0;
      }),
      alteredHeader((h) => {
        h.kdf.lanes = 2.5;
      }),
    ];
    for (const serialized of outOfBounds) {
      await expect(openVault(serialized, vectors.password, neverCalled)).rejects.toThrow(
        VaultFormatError,
      );
    }
    expect(neverCalled).not.toHaveBeenCalled();
  });

  it("is not a version 2 header", async () => {
    const malformed = [
      "not json",
      "[]",
      "{}",
      alteredHeader((h) => {
        h.v = 3;
      }),
      alteredHeader((h) => {
        h.kdf.name = "pbkdf2";
      }),
      alteredHeader((h) => {
        h.kdf.salt = "AAEC";
      }),
      alteredHeader((h) => {
        h.wrappedKey.iv = "not base64!";
      }),
      alteredHeader((h) => {
        h.wrappedKey.ciphertext = "AAEC";
      }),
    ];
    for (const serialized of malformed) {
      await expect(openVault(serialized, vectors.password, neverCalled)).rejects.toThrow(
        VaultFormatError,
      );
    }
    expect(neverCalled).not.toHaveBeenCalled();
  });
});

describe("an entry", () => {
  let entryKey: CryptoKey;
  let otherKey: CryptoKey;

  beforeAll(async () => {
    const make = () =>
      crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    entryKey = await make();
    otherKey = await make();
  });

  it("is never stored under the header's key by accident", () => {
    expect(HEADER_KEY).toBe(".vault/header");
  });

  it("round-trips under its key with a fresh nonce each time", async () => {
    const first = await encryptEntry('{"a":1} ☃', entryKey, "personal/age");
    const second = await encryptEntry('{"a":1} ☃', entryKey, "personal/age");
    expect(Object.keys(JSON.parse(first)).sort()).toEqual(["authTag", "ciphertext", "iv", "v"]);
    expect(JSON.parse(first).iv).not.toBe(JSON.parse(second).iv);
    expect(await decryptEntry(first, entryKey, "personal/age")).toBe('{"a":1} ☃');
  });

  it("does not open under another key name, another key or after damage", async () => {
    const stored = await encryptEntry("secret", entryKey, "personal/age");
    await expect(decryptEntry(stored, entryKey, "personal/name")).rejects.toThrow(VaultOpenError);
    await expect(decryptEntry(stored, otherKey, "personal/age")).rejects.toThrow(VaultOpenError);
    const damaged = JSON.stringify({
      ...JSON.parse(stored),
      authTag: Buffer.alloc(16).toString("base64"),
    });
    await expect(decryptEntry(damaged, entryKey, "personal/age")).rejects.toThrow(VaultOpenError);
  });

  it("refuses a key that is not well-formed Unicode", async () => {
    await expect(encryptEntry("x", entryKey, "personal/\uD800")).rejects.toThrow(
      VaultFormatError,
    );
    const stored = await encryptEntry("x", entryKey, "personal/a");
    await expect(decryptEntry(stored, entryKey, "personal/\uD801")).rejects.toThrow(
      VaultFormatError,
    );
  });

  it("refuses a key that is reserved for the vault", async () => {
    await expect(encryptEntry("x", entryKey, ".vault/header")).rejects.toThrow(/reserved/);
    const stored = await encryptEntry("x", entryKey, "personal/a");
    await expect(decryptEntry(stored, entryKey, ".vault/header")).rejects.toThrow(
      VaultFormatError,
    );
  });

  it("refuses plaintext and a password that are not well-formed Unicode", async () => {
    await expect(encryptEntry("a\uD800", entryKey, "k")).rejects.toThrow(VaultFormatError);
    const derivation = vi.fn<Argon2id>();
    await expect(createVault("pass\uDC00word", derivation)).rejects.toThrow(VaultFormatError);
    expect(derivation).not.toHaveBeenCalled();
  });

  it("refuses an entry key that is not an AES-256-GCM key", async () => {
    const short = await crypto.subtle.generateKey({ name: "AES-GCM", length: 128 }, false, [
      "encrypt",
      "decrypt",
    ]);
    await expect(encryptEntry("x", short, "k")).rejects.toThrow(/AES-256-GCM/);
    const stored = await encryptEntry("x", entryKey, "k");
    await expect(decryptEntry(stored, short, "k")).rejects.toThrow(/AES-256-GCM/);
  });

  it("reads plaintext back exactly, with a leading U+FEFF kept", async () => {
    const stored = await encryptEntry("\uFEFFabc", entryKey, "k");
    expect(await decryptEntry(stored, entryKey, "k")).toBe("\uFEFFabc");
  });

  it("names a version 1 entry as the old format", async () => {
    const versionOne = { ciphertext: "AAEC", iv: "AAEC", authTag: "AAEC", salt: "AAEC" };
    await expect(decryptEntry(JSON.stringify(versionOne), entryKey, "k")).rejects.toThrow(
      VaultOldFormatError,
    );
  });

  it("is refused when it is not an entry", async () => {
    for (const bad of [
      "not json",
      "null",
      "[]",
      "{}",
      '{"v":3}',
      '{"v":2,"iv":7}',
      '{"ciphertext":"AAEC"}',
    ]) {
      await expect(decryptEntry(bad, entryKey, "k")).rejects.toThrow(VaultFormatError);
    }
  });
});
