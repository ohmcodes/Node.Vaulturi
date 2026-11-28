// React Native has no WebCrypto and no WebAssembly (Hermes). We polyfill:
//  - globalThis.crypto (getRandomValues + subtle: AES-GCM, HKDF, ECDSA P-256) via react-native-quick-crypto
//  - Argon2id via the native react-native-argon2 module
// The shared crypto package then runs unchanged, and the KDF known-answer vector in
// packages/crypto/test proves byte-identical output with web/desktop (verify on a real device!).
import { install } from 'react-native-quick-crypto';
import argon2 from 'react-native-argon2';
import { setArgon2Impl, fromUtf8 } from '@vaulturi/crypto';

install();

const hexToBytes = (hex) => {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
};

setArgon2Impl(async ({ password, salt, memoryKiB, iterations, parallelism, hashLength }) => {
  const { rawHash } = await argon2(fromUtf8(password), fromUtf8(salt), {
    iterations,
    memory: memoryKiB,
    parallelism,
    hashLength,
    mode: 'argon2id',
  });
  return hexToBytes(rawHash);
});
