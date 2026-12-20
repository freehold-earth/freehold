import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import * as https from "node:https";
import { tmpdir } from "node:os";
import * as path from "node:path";
import * as tls from "node:tls";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { tlsOptions } from "../sdk/src/tls.js";

function hasOpenssl(): boolean {
  try {
    execFileSync("openssl", ["version"], { stdio: "ignore" });
    return true;
  } catch {
    console.warn("openssl missing; skipping the TLS suite");
    return false;
  }
}

describe.skipIf(!hasOpenssl())("the proof service's TLS settings", () => {
  let server: https.Server;
  let cert: Buffer;
  let port: number;

  beforeAll(async () => {
    const dir = mkdtempSync(path.join(tmpdir(), "zkp-tls-"));
    const keyFile = path.join(dir, "key.pem");
    const certFile = path.join(dir, "cert.pem");
    execFileSync(
      "openssl",
      [
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
        "-keyout", keyFile, "-out", certFile, "-days", "1",
        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
      ],
      { stdio: "ignore" },
    );
    cert = readFileSync(certFile);
    server = https.createServer(tlsOptions(cert, readFileSync(keyFile)), (_req, res) => res.end());
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    port = (server.address() as { port: number }).port;
  });

  afterAll(() => new Promise<void>((resolve) => server.close(() => resolve())));

  /** Whether a TLS client with these settings completes a handshake with the service. */
  function connects(settings: tls.ConnectionOptions): Promise<boolean> {
    return new Promise((resolve) => {
      const socket = tls.connect({ host: "127.0.0.1", port, ca: cert, ...settings });
      socket.once("secureConnect", () => {
        socket.destroy();
        resolve(true);
      });
      socket.once("error", () => resolve(false));
    });
  }

  it("accepts a client that offers a paired key exchange", async () => {
    for (const ecdhCurve of ["SecP384r1MLKEM1024", "X25519MLKEM768", "SecP256r1MLKEM768"]) {
      expect(await connects({ ecdhCurve }), ecdhCurve).toBe(true);
    }
    expect(await connects({}), "a client with default settings").toBe(true);
  });

  it("refuses a client that offers only a classical key exchange", async () => {
    for (const ecdhCurve of ["X25519", "secp384r1", "X25519:prime256v1"]) {
      expect(await connects({ ecdhCurve }), ecdhCurve).toBe(false);
    }
  });

  it("refuses a client that speaks only TLS 1.2", async () => {
    expect(await connects({ maxVersion: "TLSv1.2" })).toBe(false);
  });
});
