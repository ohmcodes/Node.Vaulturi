// packages/crypto imports hash-wasm (WebAssembly Argon2) at module load. Hermes has no WebAssembly,
// and the app installs the native Argon2 through setArgon2Impl (libs/cryptoSetup.js), so this stub
// only exists to keep the bundler happy. Reaching it means the native implementation was not set.
export async function argon2id() {
  throw new Error('Argon2 native implementation is not installed (see libs/cryptoSetup.js)');
}
