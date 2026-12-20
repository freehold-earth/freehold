/**
 * The TLS settings the proof service listens with.
 */

import type { ServerOptions } from "node:https";

// Every group pairs a classical exchange with ML-KEM, so a recorded session
// stays private if either half is later broken. The strongest pair is in a
// tuple of its own, which makes the server ask for it from any client that
// supports it.
const KEY_EXCHANGE_GROUPS = "SecP384r1MLKEM1024 / X25519MLKEM768:SecP256r1MLKEM768";

/** TLS 1.3 only, with a paired key exchange only. */
export function tlsOptions(cert: Buffer, key: Buffer): ServerOptions {
  return { cert, key, minVersion: "TLSv1.3", ecdhCurve: KEY_EXCHANGE_GROUPS };
}
