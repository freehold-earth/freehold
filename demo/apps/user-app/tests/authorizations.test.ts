import {
  attestApproval,
  deserializeAuthorizationRecord,
  generateDID,
  serializeDIDKeyPair,
  verifyApprovalAttestation,
  verifyAuthorizationRecord,
} from "@freehold-earth/identity";
import { describe, expect, it } from "vitest";
import {
  AUTHORIZATION_KEY_PREFIX,
  type AuthorizationStore,
  auditExport,
  deleteAuthorization,
  deleteAuthorizations,
  issueAuthorizedDid,
  listAuthorizations,
  mergeAuthorizations,
  wellFormed,
} from "../src/authorizations";
import { StoreResetError } from "../src/context-store";
import type { RootIdentity } from "../src/types";

/** In-memory stand-in for the context store client: the same four calls, no crypto. */
class FakeStore implements AuthorizationStore {
  entries = new Map<string, unknown>();
  unreadable = new Set<string>();
  async listKeys(): Promise<string[]> {
    return [...this.entries.keys()];
  }
  async get<T>(key: string): Promise<{ data: T } | null> {
    if (this.unreadable.has(key)) throw new Error("tag doesn't match");
    return this.entries.has(key) ? { data: this.entries.get(key) as T } : null;
  }
  async put<T>(key: string, data: T): Promise<void> {
    this.entries.set(key, data);
  }
  async delete(key: string): Promise<boolean> {
    return this.entries.delete(key);
  }
}

async function root(): Promise<RootIdentity> {
  const s = serializeDIDKeyPair(await generateDID());
  return { did: s.did, publicKey: s.publicKey, privateKey: s.privateKey, createdAt: s.createdAt };
}

const context = { verificationType: "age", metadata: { businessId: "demo-business" } };

describe("issueAuthorizedDid", () => {
  it("hands back the DID's key so the approval can be signed, and stores only the record", async () => {
    const store = new FakeStore();
    const issued = await issueAuthorizedDid(store, await root(), "age at a shop", context);
    expect(issued.keyPair.did).toBe(issued.did);
    const attestation = await attestApproval("request-1", issued.keyPair);
    expect(await verifyApprovalAttestation("request-1", attestation)).toBe(true);
    expect(JSON.stringify([...store.entries.values()])).not.toContain(
      JSON.stringify(Array.from(issued.keyPair.privateKey)),
    );
  });

  it("stores a record the root DID verifies, under a key that does not name the DID", async () => {
    const store = new FakeStore();
    const identity = await root();

    const issued = await issueAuthorizedDid(store, identity, "Age verification at Demo", context);

    expect(issued.did).toMatch(/^did:key:z/);
    expect(issued.did).not.toBe(identity.did);
    const [key] = [...store.entries.keys()];
    expect(key).toMatch(new RegExp(`^${AUTHORIZATION_KEY_PREFIX}[0-9a-f]{32}$`));
    expect(key).not.toContain(issued.did);
    expect(key).not.toContain(identity.did);
    const record = deserializeAuthorizationRecord(issued.record);
    expect(record.rootDid).toBe(identity.did);
    expect(record.ephemeralDid).toBe(issued.did);
    expect(await verifyAuthorizationRecord(record)).toBe(true);
  });

  it("keeps the records in the identity domain, not the personal one", async () => {
    const store = new FakeStore();
    await issueAuthorizedDid(store, await root(), "p", context);
    for (const key of store.entries.keys()) {
      expect(key.startsWith("identity/")).toBe(true);
      expect(key.startsWith("personal")).toBe(false);
    }
  });

  it("keeps the request's window as metadata, never as the record's own expiry", async () => {
    const store = new FakeStore();
    const issued = await issueAuthorizedDid(store, await root(), "p", {
      ...context,
      metadata: { requestExpiresAt: "2026-11-04T10:05:00Z", policyId: undefined },
    });
    expect(issued.record.expiresAt).toBeUndefined();
    expect(issued.record.context.metadata).toEqual({ requestExpiresAt: "2026-11-04T10:05:00Z" });
    expect(await verifyAuthorizationRecord(deserializeAuthorizationRecord(issued.record))).toBe(true);
  });

  it("signs well-formed strings even when a business sent a lone surrogate", async () => {
    const store = new FakeStore();
    const issued = await issueAuthorizedDid(store, await root(), "age at \ud800Shop", {
      verificationType: "age",
      metadata: { businessId: "biz-\udc00", requestId: "r1", count: 2, tags: ["a\ud800", { k: "v\udc00" }] },
    });
    expect(issued.record.purpose).toBe("age at \ufffdShop");
    expect(issued.record.context.metadata).toEqual({
      businessId: "biz-\ufffd",
      requestId: "r1",
      count: 2,
      tags: ["a\ufffd", { k: "v\ufffd" }],
    });
    expect(await verifyAuthorizationRecord(deserializeAuthorizationRecord(issued.record))).toBe(true);
  });

  it("wellFormed leaves paired surrogates alone", () => {
    expect(wellFormed("ok \ud83d\ude00 \ud800 \udc00")).toBe("ok \ud83d\ude00 \ufffd \ufffd");
  });
});

describe("listAuthorizations", () => {
  it("returns only records, newest first, skipping a value that is not one", async () => {
    const store = new FakeStore();
    const identity = await root();
    await store.put("personal/age", { birthDate: "1990-05-15" });
    await store.put(AUTHORIZATION_KEY_PREFIX + "junk", { nope: true });
    await store.put(AUTHORIZATION_KEY_PREFIX + "corrupt", { nope: true });
    store.unreadable.add(AUTHORIZATION_KEY_PREFIX + "corrupt");
    const first = await issueAuthorizedDid(store, identity, "first", context);
    await new Promise((r) => setTimeout(r, 5));
    const second = await issueAuthorizedDid(store, identity, "second", context);

    const records = await listAuthorizations(store);

    expect(records.map((r) => r.ephemeralDid)).toEqual([second.did, first.did]);
  });
});

describe("listAuthorizations during a vault reset", () => {
  it("returns nothing from the old vault when a read in flight reports the reset", async () => {
    const store = new FakeStore();
    const identity = await root();
    await issueAuthorizedDid(store, identity, "first", context);
    await issueAuthorizedDid(store, identity, "second", context);
    // The first read is answered before the reset and the second after it.
    let reads = 0;
    const get = store.get.bind(store);
    store.get = async <T,>(key: string) => {
      reads += 1;
      if (reads > 1) throw new StoreResetError();
      return get<T>(key);
    };

    await expect(listAuthorizations(store)).rejects.toThrow(StoreResetError);
  });
});

describe("mergeAuthorizations", () => {
  it("unions by ephemeral DID, newest first", async () => {
    const store = new FakeStore();
    const identity = await root();
    const a = await issueAuthorizedDid(store, identity, "a", context);
    await new Promise((r) => setTimeout(r, 5));
    const b = await issueAuthorizedDid(store, identity, "b", context);
    const merged = mergeAuthorizations([b.record], [a.record, b.record]);
    expect(merged.map((r) => r.ephemeralDid)).toEqual([b.did, a.did]);
  });
});

describe("auditExport", () => {
  it("round-trips every record through the identity package and verifies", async () => {
    const store = new FakeStore();
    const identity = await root();
    await issueAuthorizedDid(store, identity, "a", context);
    await issueAuthorizedDid(store, identity, "b", context);

    const exported = auditExport(identity.did, await listAuthorizations(store));
    const parsed = JSON.parse(JSON.stringify(exported)) as typeof exported;

    expect(parsed.rootDid).toBe(identity.did);
    expect(parsed.records).toHaveLength(2);
    for (const serialized of parsed.records) {
      const record = deserializeAuthorizationRecord(serialized);
      expect(record.rootDid).toBe(identity.did);
      expect(await verifyAuthorizationRecord(record)).toBe(true);
    }
  });
});

describe("deleteAuthorization", () => {
  it("removes the one record it is given the key of", async () => {
    const store = new FakeStore();
    const identity = await root();
    const kept = await issueAuthorizedDid(store, identity, "kept", context);
    const undone = await issueAuthorizedDid(store, identity, "undone", context);
    expect(await deleteAuthorization(store, undone.key)).toBe(true);
    expect((await listAuthorizations(store)).map((r) => r.ephemeralDid)).toEqual([kept.did]);
  });
});

describe("deleteAuthorizations", () => {
  it("removes the records and nothing else", async () => {
    const store = new FakeStore();
    await store.put("personal/age", { birthDate: "1990-05-15" });
    await store.put("root-identity", { did: "did:key:z" });
    await issueAuthorizedDid(store, await root(), "p", context);
    await issueAuthorizedDid(store, await root(), "q", context);

    expect(await deleteAuthorizations(store)).toBe(2);
    expect([...store.entries.keys()].sort()).toEqual(["personal/age", "root-identity"]);
  });
});
