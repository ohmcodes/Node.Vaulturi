// Argon2id runs in a Web Worker so the UI stays responsive during the ~1 s, 64 MiB derivation.
import { argon2id } from 'hash-wasm';

self.onmessage = async (e) => {
  const { id, password, salt, memoryKiB, iterations, parallelism, hashLength } = e.data;
  try {
    const out = await argon2id({ password, salt, memorySize: memoryKiB, iterations, parallelism, hashLength, outputType: 'binary' });
    self.postMessage({ id, out }, [out.buffer]);
  } catch (err) {
    self.postMessage({ id, error: String(err?.message || err) });
  } finally {
    password.fill?.(0);
  }
};
