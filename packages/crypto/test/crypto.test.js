import test from 'node:test';
import assert from 'node:assert/strict';
import {
  b64u, fromB64u, base32, fromBase32, randomBytes,
  generateSecretKey, parseSecretKey, newSalt, deriveMasterKeys, validateKdfParams,
  encryptJSON, decryptJSON, createVaultKey, unwrapVaultKey, rewrapVaultKey, aad,
  generateDeviceKeyPair, exportPublicJwk, signLogin, verifyLogin,
  generateLocalKey, sealVaultKeyForQuickUnlock, openQuickUnlock,
  signBiometric, verifyBiometric, sealVaultKeyForDevice, openDeviceSealed,
} from '../src/index.js';

// Fast params for tests only (still above the validator floor).
const P = { alg: 'argon2id', memoryKiB: 19456, iterations: 2, parallelism: 1, v: 1 };

test('base64url round-trips', () => {
  for (const n of [0, 1, 2, 3, 31, 32, 100]) {
    const b = randomBytes(n);
    assert.deepEqual(fromB64u(b64u(b)), b);
  }
  assert.throws(() => fromB64u('a+b/'));
});

test('crockford base32 round-trips', () => {
  for (let i = 0; i < 20; i++) {
    const b = randomBytes(16);
    assert.deepEqual(fromBase32(base32(b)), b);
  }
});

test('secret key format', () => {
  const sk = generateSecretKey();
  assert.match(sk, /^VK1-[0-9A-Z]{6}-[0-9A-Z]{6}-[0-9A-Z]{6}-[0-9A-Z]{6}-[0-9A-Z]{2}$/);
  assert.equal(parseSecretKey(sk).length, 16);
  assert.equal(parseSecretKey(sk.toLowerCase()).length, 16);
  assert.throws(() => parseSecretKey('nope'));
});

test('kdf param validation rejects weak params', () => {
  assert.throws(() => validateKdfParams({ ...P, memoryKiB: 1024 }));
  assert.throws(() => validateKdfParams({ ...P, alg: 'pbkdf2' }));
  assert.ok(validateKdfParams(P));
});

test('derivation is deterministic and depends on password AND secret key', async () => {
  const salt = newSalt();
  const sk = generateSecretKey();
  const a = await deriveMasterKeys({ password: 'correct horse', secretKey: sk, salt, params: P });
  const b = await deriveMasterKeys({ password: 'correct horse', secretKey: sk, salt, params: P });
  const c = await deriveMasterKeys({ password: 'correct horsf', secretKey: sk, salt, params: P });
  const d = await deriveMasterKeys({ password: 'correct horse', secretKey: generateSecretKey(), salt, params: P });
  assert.equal(a.authKey, b.authKey);
  assert.notEqual(a.authKey, c.authKey);
  assert.notEqual(a.authKey, d.authKey);
  // NFKC normalization: full-width vs ascii digits derive the same key
  const e = await deriveMasterKeys({ password: 'pass１', secretKey: sk, salt, params: P });
  const f = await deriveMasterKeys({ password: 'pass1', secretKey: sk, salt, params: P });
  assert.equal(e.authKey, f.authKey);
});

// Known-answer vector. If this changes, every existing vault becomes unreadable: any client
// (web, desktop, mobile native Argon2) MUST reproduce exactly this value.
test('KDF known-answer vector (protocol lock)', async () => {
  const r = await deriveMasterKeys({
    password: 'correct horse battery staple',
    secretKey: 'VK1-000000-000000-000000-000000-00',
    salt: 'AAAAAAAAAAAAAAAAAAAAAA',
    params: P,
  });
  assert.equal(r.authKey, 'SzsHhsaYEdtAQIfI6yvGQmlkfD9Mo2lxt1X9odKfsBs');
});

test('vault key wrap / unwrap / rewrap and item encryption', async () => {
  const salt = newSalt();
  const sk = generateSecretKey();
  const { encKey } = await deriveMasterKeys({ password: 'pw-1', secretKey: sk, salt, params: P });
  const { wrapped, key } = await createVaultKey(encKey);

  const id = crypto.randomUUID();
  const blob = await encryptJSON(key, { password: 'hunter2' }, aad.itemSecret(id));
  assert.ok(!blob.includes('hunter2'));

  const key2 = await unwrapVaultKey(encKey, wrapped);
  assert.deepEqual(await decryptJSON(key2, blob, aad.itemSecret(id)), { password: 'hunter2' });

  // AAD binding: moving a blob to another item or part fails
  await assert.rejects(decryptJSON(key2, blob, aad.itemSecret(crypto.randomUUID())));
  await assert.rejects(decryptJSON(key2, blob, aad.itemMeta(id)));

  // Password change keeps the same vault key
  const { encKey: newEnc } = await deriveMasterKeys({ password: 'pw-2', secretKey: sk, salt: newSalt(), params: P });
  const rewrapped = await rewrapVaultKey(encKey, newEnc, wrapped);
  const key3 = await unwrapVaultKey(newEnc, rewrapped);
  assert.deepEqual(await decryptJSON(key3, blob, aad.itemSecret(id)), { password: 'hunter2' });
  await assert.rejects(unwrapVaultKey(encKey, rewrapped));
});

test('tampered ciphertext is rejected', async () => {
  const { key } = await createVaultKey(
    (await deriveMasterKeys({ password: 'x', secretKey: generateSecretKey(), salt: newSalt(), params: P })).encKey,
  );
  const blob = await encryptJSON(key, { a: 1 }, 'ctx');
  const [v, iv, ct] = blob.split('.');
  const bytes = fromB64u(ct);
  bytes[0] ^= 1;
  await assert.rejects(decryptJSON(key, `${v}.${iv}.${b64u(bytes)}`, 'ctx'));
  await assert.rejects(decryptJSON(key, 'v2.x.y', 'ctx'));
});

test('two encryptions of the same value differ (fresh IV)', async () => {
  const { key } = await createVaultKey(
    (await deriveMasterKeys({ password: 'x', secretKey: generateSecretKey(), salt: newSalt(), params: P })).encKey,
  );
  const a = await encryptJSON(key, 'same', 'c');
  const b = await encryptJSON(key, 'same', 'c');
  assert.notEqual(a, b);
});

test('device key sign / verify', async () => {
  const kp = await generateDeviceKeyPair(false);
  const jwk = await exportPublicJwk(kp.publicKey);
  assert.equal(jwk.crv, 'P-256');
  assert.equal(jwk.d, undefined);
  const sig = await signLogin(kp.privateKey, 'nonce-1', 'dev-1');
  assert.equal(await verifyLogin(jwk, 'nonce-1', 'dev-1', sig), true);
  assert.equal(await verifyLogin(jwk, 'nonce-2', 'dev-1', sig), false);
  assert.equal(await verifyLogin(jwk, 'nonce-1', 'dev-2', sig), false);
});

test('quick unlock needs both the device key and the server share', async () => {
  const importKey = (raw) => globalThis.crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  const encKey = await importKey(randomBytes(32));
  const { wrapped, key } = await createVaultKey(encKey);
  const localKey = await generateLocalKey();
  const share = b64u(randomBytes(32));
  const sid = 'sid-1';
  const sealed = await sealVaultKeyForQuickUnlock({ encKey, wrappedVaultKey: wrapped, localKey, share, sid });

  const opened = await openQuickUnlock({ sealed, localKey, share, sid });
  const ct = await encryptJSON(key, { a: 1 }, 'x');
  assert.deepEqual(await decryptJSON(opened, ct, 'x'), { a: 1 });

  await assert.rejects(openQuickUnlock({ sealed, localKey, share: b64u(randomBytes(32)), sid }));
  await assert.rejects(openQuickUnlock({ sealed, localKey: await generateLocalKey(), share, sid }));
  await assert.rejects(openQuickUnlock({ sealed, localKey, share, sid: 'sid-2' }));
});

test('biometric proof is bound to the nonce and device, and is not a login signature', async () => {
  const kp = await generateDeviceKeyPair(false);
  const jwk = await exportPublicJwk(kp.publicKey);
  const sig = await signBiometric(kp.privateKey, 'bio.n1', 'dev-1');
  assert.equal(await verifyBiometric(jwk, 'bio.n1', 'dev-1', sig), true);
  assert.equal(await verifyBiometric(jwk, 'bio.n2', 'dev-1', sig), false);
  assert.equal(await verifyBiometric(jwk, 'bio.n1', 'dev-2', sig), false);
  assert.equal(await verifyLogin(jwk, 'bio.n1', 'dev-1', sig), false, 'not valid as a login signature');
  const login = await signLogin(kp.privateKey, 'bio.n1', 'dev-1');
  assert.equal(await verifyBiometric(jwk, 'bio.n1', 'dev-1', login), false, 'a login signature is not a biometric proof');
});

test('a vault key sealed for the device opens only with that device key', async () => {
  const importKey = (raw) => globalThis.crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  const encKey = await importKey(randomBytes(32));
  const { wrapped, key } = await createVaultKey(encKey);
  const localKey = await importKey(randomBytes(32));
  const sealed = await sealVaultKeyForDevice({ encKey, wrappedVaultKey: wrapped, localKey, deviceId: 'dev-1' });
  const opened = await openDeviceSealed({ sealed, localKey, deviceId: 'dev-1' });
  assert.deepEqual(await decryptJSON(opened, await encryptJSON(key, { a: 1 }, 'x'), 'x'), { a: 1 });
  await assert.rejects(openDeviceSealed({ sealed, localKey: await importKey(randomBytes(32)), deviceId: 'dev-1' }));
  await assert.rejects(openDeviceSealed({ sealed, localKey, deviceId: 'dev-2' }));
});
