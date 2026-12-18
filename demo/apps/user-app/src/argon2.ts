/**
 * Argon2id for the browser, which has none built in.
 *
 * The derivation is a WebAssembly program built from Go's argon2 package
 * (`make argon2-wasm` at the repository root).
 */

/** One Argon2id derivation of a 32-byte key. */
export interface Argon2idRequest {
  password: Uint8Array;
  salt: Uint8Array;
  passes: number;
  memoryKiB: number;
  lanes: number;
}

/** Derives a 32-byte key with Argon2id. */
export type Argon2id = (request: Argon2idRequest) => Promise<Uint8Array>;

/**
 * Derive a key in a worker, so the page stays responsive, and end the worker
 * afterwards, so the memory the derivation used is returned.
 */
export const argon2idInWorker: Argon2id = (request) =>
  new Promise((resolve, reject) => {
    const worker = new Worker(`${import.meta.env.BASE_URL}argon2/worker.js`);
    const finish = (settle: () => void) => {
      worker.terminate();
      settle();
    };
    worker.onmessage = (event: MessageEvent<{ key?: Uint8Array; error?: string }>) => {
      const { key, error } = event.data;
      finish(() =>
        key ? resolve(key) : reject(new Error(`Key derivation failed: ${error ?? "no key"}`)),
      );
    };
    worker.onerror = (event) =>
      finish(() => reject(new Error(`Key derivation failed: ${event.message}`)));
    worker.postMessage(request);
  });
