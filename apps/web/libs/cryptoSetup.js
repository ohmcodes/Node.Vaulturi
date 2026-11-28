// Route the shared crypto package's Argon2id through a Web Worker.
import { setArgon2Impl } from '@vaulturi/crypto';

let worker;
let seq = 0;
const waiting = new Map();

function getWorker() {
  if (!worker) {
    worker = new Worker(new URL('./kdf.worker.js', import.meta.url), { type: 'module' });
    worker.onmessage = (e) => {
      const p = waiting.get(e.data.id);
      if (!p) return;
      waiting.delete(e.data.id);
      if (e.data.error) p.reject(new Error(e.data.error));
      else p.resolve(e.data.out);
    };
  }
  return worker;
}

setArgon2Impl(
  ({ password, salt, memoryKiB, iterations, parallelism, hashLength }) =>
    new Promise((resolve, reject) => {
      const id = ++seq;
      waiting.set(id, { resolve, reject });
      // copy: the caller wipes its own buffer after this returns
      getWorker().postMessage({ id, password: new Uint8Array(password), salt, memoryKiB, iterations, parallelism, hashLength });
    }),
);
