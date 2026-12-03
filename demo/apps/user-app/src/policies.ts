/**
 * The end-user's S-PAL policies, kept in the vault.
 *
 * A policy is the end-user's data: it lives in the context store, encrypted
 * like everything else, under `policies/{name}` where `name` is the last
 * segment of its id `spal:{owner DID}:{name}`. The owner DID stays inside
 * the encrypted value; the store sees keys in the clear and may sync them.
 * The agent reads policies here at every decision, so what this file writes
 * is what decides. The shape is the spec's (spec/schemas/spal/v1.0), not a
 * local one: the agent validates exactly this document.
 */

import { exportTerms, termsHash } from "@freehold-earth/identity";

export const POLICY_KEY_PREFIX = "policies/";

/** The four store calls policies need; the context store client satisfies it. */
export interface PolicyStore {
  listKeys(): Promise<string[]>;
  get<T>(key: string): Promise<{ data: T } | null>;
  put<T>(key: string, data: T): Promise<unknown>;
  delete(key: string): Promise<boolean>;
}

// --- The S-PAL 1.0 policy shape (spec/schemas/spal/v1.0/schema.json) ---

export type IdentityType = "ephemeral_required" | "persistent_allowed" | "any";
export type ProofType = "zkp" | "attestation" | "signature";
export type DerivativePermission =
  | "forbidden"
  | "allowed"
  | "requires_payment"
  | "requires_consent"
  | "anonymized_only";

export interface IdentityLinkage {
  ephemeral_required: boolean;
  proof_of_root_allowed?: boolean;
  zk_continuity_allowed?: boolean;
}

/** Whose machine may work on the data under a rule (S-PAL 1.1), least to most permissive. */
export type Operator =
  | "device_only"
  | "owned_hardware"
  | "community_node"
  | "federated_operator"
  | "attested_enclave"
  | "any";

export interface CustodyPolicy {
  /** A ceiling: this kind of operator or a safer one. Absent, a rule means owned_hardware. */
  operator: Operator;
  hosted_models?: "forbidden" | "allowed";
  attestation_required?: boolean;
}

export interface Conditions {
  identity?: { type?: IdentityType; linkage?: IdentityLinkage | "forbidden" | "allowed" };
  custody?: CustodyPolicy;
  proofs?: { type: ProofType; claim: string; params?: Record<string, unknown> }[];
  retention?: { max_seconds: number; audit_log?: boolean };
  derivatives?: {
    training?: DerivativePermission;
    aggregation?: DerivativePermission;
    resale?: DerivativePermission;
  };
  payment?: { protocol: "x402" | "lightning" | "cardano"; amount: number; currency: "sats" | "lovelace" | "usd_cents" };
}

export interface AccessRule {
  id: string;
  context_scope: string;
  conditions: Conditions;
}

export type SPALPolicy = {
  version: "1.0" | "1.1";
  /** `spal:{owner DID}:{name}`; the agent requires the owner to match */
  id: string;
  name: string;
  description?: string;
  /** The end-user's root DID; never shown to a business */
  owner: string;
  rules: AccessRule[];
  enforcement?: { smart_contract?: string; validators?: string[]; dispute_resolution?: string };
  created?: string;
  updated?: string;
  signature?: string;
};

/** A policy as listed from the vault, with the hash of its terms. */
export interface StoredPolicy {
  key: string;
  policy: SPALPolicy;
  termsHash: string;
}

/** The name segment of a policy's id: its key under `policies/`. */
export function policyKeyName(policy: SPALPolicy): string {
  return policy.id.slice(policy.id.lastIndexOf(":") + 1);
}

const SEED_CONDITIONS: Conditions = {
  identity: { type: "ephemeral_required" },
  proofs: [{ type: "zkp", claim: "age" }],
  retention: { max_seconds: 0, audit_log: true },
  derivatives: { training: "forbidden", aggregation: "forbidden", resale: "forbidden" },
};

/**
 * The demo's one policy: age may be verified by a business that holds an
 * ephemeral identity and receives a zero-knowledge proof; nothing is kept
 * and nothing is derived. Age may be worked on at a federated operator (the
 * demo's community node); the health rule says nothing about custody, so
 * health data stays on hardware the end-user controls, which is the demo's
 * refusal. The two scopes are in different domains on purpose: an ask reads
 * a scope's whole domain, so a stricter rule in the same domain would hold
 * the age ask back too.
 * Its terms match the agent's seed fixture (the `demo-seed` vector of
 * spec/schemas/spal/v1.0/terms-vectors.json).
 */
export function seedPolicy(rootDid: string, now: string): SPALPolicy {
  return {
    version: "1.1",
    id: `spal:${rootDid}:age-verification`,
    name: "Age Verification Only",
    description: "Allow businesses to verify age without revealing birth date",
    owner: rootDid,
    created: now,
    updated: now,
    rules: [
      {
        id: "rule-age",
        context_scope: "personal/age",
        conditions: { ...SEED_CONDITIONS, custody: { operator: "federated_operator" } },
      },
      {
        id: "rule-allergies",
        context_scope: "health/allergies",
        // No proof: there is no allergy claim to prove; the rest as for age.
        conditions: {
          identity: { type: "ephemeral_required" },
          retention: { max_seconds: 0, audit_log: true },
          derivatives: { training: "forbidden", aggregation: "forbidden", resale: "forbidden" },
        },
      },
    ],
  };
}

async function policyKeys(store: PolicyStore): Promise<string[]> {
  return (await store.listKeys()).filter((k) => k.startsWith(POLICY_KEY_PREFIX)).sort();
}

/** The one rule the demo seed had before S-PAL 1.1, exactly as the app wrote it. */
const PRE_1_1_SEED_RULE: AccessRule = {
  id: "rule-age",
  context_scope: "personal/age",
  conditions: SEED_CONDITIONS,
};

/** Structural equality, key order aside. */
function sameShape(a: unknown, b: unknown): boolean {
  const sort = (v: unknown): unknown =>
    Array.isArray(v)
      ? v.map(sort)
      : v && typeof v === "object"
        ? Object.fromEntries(
            Object.entries(v as Record<string, unknown>)
              .sort(([x], [y]) => (x < y ? -1 : x > y ? 1 : 0))
              .map(([k, val]) => [k, sort(val)]),
          )
        : v;
  return JSON.stringify(sort(a)) === JSON.stringify(sort(b));
}

/** Whether a stored policy is the demo seed from before S-PAL 1.1, untouched by the end-user. */
function isPre11Seed(policy: SPALPolicy): boolean {
  return (
    policy.version === "1.0" &&
    policy.rules.length === 1 &&
    sameShape(policy.rules[0], PRE_1_1_SEED_RULE)
  );
}

/**
 * Seed the demo policy when the vault holds no policy at all, and bring the
 * demo seed from before S-PAL 1.1 up to date. Only the old seed exactly as
 * the app wrote it is replaced: a policy the end-user has changed, even under
 * the seed's key, is theirs and is left alone.
 */
export async function ensureSeedPolicy(store: PolicyStore, rootDid: string): Promise<void> {
  const fresh = seedPolicy(rootDid, new Date().toISOString());
  const key = POLICY_KEY_PREFIX + policyKeyName(fresh);
  const keys = await policyKeys(store);
  if (keys.length === 0) {
    await store.put(key, fresh);
    return;
  }
  if (keys.includes(key)) {
    const stored = await store.get<unknown>(key);
    if (stored && isPolicyShaped(stored.data) && isPre11Seed(stored.data)) {
      await store.put(key, fresh);
    }
  }
}

/**
 * Whether a vault value has the shape this app renders and the agent reads:
 * the fields the Policies tab and the service request touch, as the types
 * say. The agent validates the full document; this keeps one damaged entry
 * from taking the page down.
 */
export function isPolicyShaped(value: unknown): value is SPALPolicy {
  if (typeof value !== "object" || value === null) return false;
  const p = value as Record<string, unknown>;
  return (
    (p.version === "1.0" || p.version === "1.1") &&
    typeof p.id === "string" &&
    typeof p.name === "string" &&
    typeof p.owner === "string" &&
    (p.description === undefined || typeof p.description === "string") &&
    Array.isArray(p.rules) &&
    p.rules.every(
      (r) =>
        typeof r === "object" &&
        r !== null &&
        typeof (r as Record<string, unknown>).id === "string" &&
        typeof (r as Record<string, unknown>).context_scope === "string" &&
        typeof (r as Record<string, unknown>).conditions === "object" &&
        (r as Record<string, unknown>).conditions !== null,
    )
  );
}

/**
 * Every usable policy in the vault, by key, with the hash of its terms. An
 * entry that is not a policy, or whose terms cannot be exported, is skipped
 * with a warning so the rest still list; the agent refuses it on its own.
 */
export async function listPolicies(store: PolicyStore): Promise<StoredPolicy[]> {
  const listed: StoredPolicy[] = [];
  for (const key of await policyKeys(store)) {
    const entry = await store.get<unknown>(key);
    if (!entry) continue;
    if (!isPolicyShaped(entry.data)) {
      console.warn(`Skipping ${key}: not a policy`);
      continue;
    }
    try {
      listed.push({ key, policy: entry.data, termsHash: await termsHash(entry.data) });
    } catch (err) {
      console.warn("Skipping %s: its terms cannot be exported", key, err);
    }
  }
  return listed;
}

/** Whether a policy has a rule governing ``scope`` (the rule's scope or a path under it). */
export function governs(policy: SPALPolicy, scope: string): boolean {
  return policy.rules.some(
    (r) => scope === r.context_scope || scope.startsWith(`${r.context_scope}/`),
  );
}

/** Remove every policy, as a vault reset does; a policy must not outlive its owner. */
export async function deletePolicies(store: PolicyStore): Promise<void> {
  for (const key of await policyKeys(store)) {
    await store.delete(key);
  }
}

/** What a business is shown of a policy: its terms, by the protocol's export. */
export function termsOf(policy: SPALPolicy) {
  return exportTerms(policy);
}
