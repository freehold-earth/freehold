// Derives one Argon2id key and posts it back. The page ends this worker after
// one answer, which is what frees the memory the derivation used.
importScripts("wasm_exec.js");

self.onmessage = async (event) => {
  try {
    const response = await fetch("argon2.wasm");
    if (!response.ok) {
      throw new Error(`the key derivation program did not load (HTTP ${response.status})`);
    }
    const go = new Go();
    const { instance } = await WebAssembly.instantiate(await response.arrayBuffer(), go.importObject);
    void go.run(instance);

    const { password, salt, passes, memoryKiB, lanes } = event.data;
    const key = self.freeholdArgon2id(password, salt, passes, memoryKiB, lanes);
    if (typeof key === "string") {
      throw new Error(key);
    }
    self.postMessage({ key }, [key.buffer]);
  } catch (error) {
    self.postMessage({ error: error instanceof Error ? error.message : String(error) });
  }
};
