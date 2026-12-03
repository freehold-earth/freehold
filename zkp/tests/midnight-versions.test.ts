import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

/**
 * The Midnight release set this repository runs on.
 * Midnight publishes which versions work together, so these move as one set:
 * https://docs.midnight.network/relnotes/support-matrix
 */
const MIDNIGHT = {
  /** The Compact compiler. */
  compiler: "0.36.0",
  /** Container images, by repository. */
  images: {
    "midnightntwrk/indexer-standalone": "4.4.101",
    "midnightntwrk/midnight-node": "2.1.101",
    "midnightntwrk/proof-server": "9.0.0",
  } as Record<string, string>,
  /** npm packages. `oneCopy` marks a package whose values fail a class check across two installed copies. */
  packages: {
    "@midnight-ntwrk/compact-js": { version: "3.0.0" },
    "@midnight-ntwrk/compact-runtime": { version: "0.21.0" },
    "@midnight-ntwrk/midnight-js-contracts": { version: "5.0.0" },
    "@midnight-ntwrk/midnight-js-http-client-proof-provider": { version: "5.0.0" },
    "@midnight-ntwrk/midnight-js-indexer-public-data-provider": { version: "5.0.0" },
    "@midnight-ntwrk/midnight-js-level-private-state-provider": { version: "5.0.0" },
    "@midnight-ntwrk/midnight-js-node-zk-config-provider": { version: "5.0.0" },
    "@midnight-ntwrk/midnight-js-types": { version: "5.0.0" },
    "@midnight-ntwrk/midnight-js-utils": { version: "5.0.0" },
    "@midnightntwrk/ledger-v9": { version: "1.0.0", oneCopy: true },
    "@midnightntwrk/onchain-runtime-v4": { version: "4.0.0", oneCopy: true },
    "@midnightntwrk/wallet-sdk": { version: "2.0.0" },
  } as Record<string, { version: string; oneCopy?: boolean }>,
};

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const MIDNIGHT_PACKAGE = /^@midnight-?ntwrk\//;

const read = (path: string): string => readFileSync(resolve(ROOT, path), "utf8");

/** Tracked files matching any of the patterns, relative to the repository root. */
function tracked(...patterns: string[]): string[] {
  const out = execFileSync("git", ["ls-files", "--", ...patterns], { cwd: ROOT, encoding: "utf8" });
  return out.split("\n").filter(Boolean);
}

/** Every first capture group of `pattern` in `text`. */
const captures = (text: string, pattern: RegExp): string[] => [...text.matchAll(pattern)].map((m) => m[1]);

describe("Midnight versions", () => {
  it("every manifest declares the pinned version of each Midnight package", () => {
    const declared: Record<string, string> = {};
    const pinned: Record<string, string | undefined> = {};
    for (const manifest of tracked("package.json", "*/package.json")) {
      const { dependencies, devDependencies, peerDependencies } = JSON.parse(read(manifest));
      for (const [name, range] of Object.entries({ ...peerDependencies, ...devDependencies, ...dependencies })) {
        if (!MIDNIGHT_PACKAGE.test(name)) continue;
        declared[`${manifest} ${name}`] = String(range);
        pinned[`${manifest} ${name}`] = MIDNIGHT.packages[name]?.version;
      }
    }
    expect(declared).toEqual(pinned);
    const used = new Set(Object.keys(declared).map((key) => key.split(" ")[1]));
    expect([...used].sort()).toEqual(Object.keys(MIDNIGHT.packages).sort());
  });

  it("the workspace installs one copy of each package that must not be duplicated", () => {
    const overrides = Object.fromEntries(
      [...read("pnpm-workspace.yaml").matchAll(/^\s+"(@midnight-?ntwrk\/[^"]+)":\s*(\S+)\s*$/gm)].map((m) => [m[1], m[2]]),
    );
    const lockfile = read("pnpm-lock.yaml");
    for (const [name, { version, oneCopy }] of Object.entries(MIDNIGHT.packages)) {
      if (!oneCopy) continue;
      const installed = new Set(captures(lockfile, new RegExp(`^  '?${name}@(\\d[^:'()]*)`, "gm")));
      expect({ name, override: overrides[name], installed: [...installed] }).toEqual({
        name,
        override: version,
        installed: [version],
      });
    }
  });

  it("every compose file runs the pinned Midnight images", () => {
    const running: Record<string, string> = {};
    const pinned: Record<string, string | undefined> = {};
    for (const file of tracked("*compose*.yml", "*compose*.yaml")) {
      for (const image of captures(read(file), /^\s+image:\s*["']?(\S*midnight\S*?)["']?\s*$/gm)) {
        const [repository, tag] = image.split(":");
        running[`${file} ${repository}`] = tag;
        pinned[`${file} ${repository}`] = MIDNIGHT.images[repository];
      }
    }
    expect(running).toEqual(pinned);
    const used = new Set(Object.keys(running).map((key) => key.split(" ")[1]));
    expect([...used].sort()).toEqual(Object.keys(MIDNIGHT.images).sort());
  });

  it("the compiler version is the same everywhere it is named", () => {
    const sites: [string, RegExp][] = [
      [".github/workflows/live-midnight.yml", /COMPACT_VERSION:\s*"([^"]+)"/g],
      ["zkp/Makefile", /\.compact\/versions\/([\d.]+)\//g],
      ["zkp/README.md", /\.compact\/versions\/([\d.]+)\//g],
      ["zkp/sdk/src/midnight/contract-module.ts", /compact update ([\d.]+\d)/g],
    ];
    for (const [file, pattern] of sites) {
      const named = captures(read(file), pattern);
      expect({ file, named: [...new Set(named)] }).toEqual({ file, named: [MIDNIGHT.compiler] });
    }
  });
});
