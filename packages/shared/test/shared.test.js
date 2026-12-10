import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CATEGORIES, getCategory, splitFields, generatePassword, generatePassphrase, randomInt,
  estimateEntropy, totpCode, searchItems, WORDS, GENERATORS,
  generatePin, generateHex, generateBase64, generateJwtSecret, generateUuid, generateApiKey, generateUsername,
  generateWifiKey, generateBackupCodes,
} from '../src/index.js';

test('extra generators produce the right shapes', () => {
  for (let i = 0; i < 200; i++) {
    const pin = generatePin({ length: 4 });
    assert.match(pin, /^\d{4}$/);
    assert.notEqual(pin, '1234');
    assert.ok(!/^(\d)\1+$/.test(pin));
  }
  assert.match(generateHex({ bytes: 32 }), /^[0-9a-f]{64}$/);
  assert.match(generateBase64({ bytes: 32, urlSafe: true }), /^[A-Za-z0-9_-]{43}$/);
  assert.match(generateBase64({ bytes: 32 }), /^[A-Za-z0-9+/]{43}=$/);
  assert.equal(generateJwtSecret({ alg: 'HS512' }).length, 86);
  assert.match(generateUuid(), /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.match(generateApiKey({ prefix: 'sk_live_', length: 32 }), /^sk_live_[A-Za-z0-9]{32}$/);
  assert.match(generateUsername(), /^[a-z]+-[a-z]+-\d{4}$/);
  assert.equal(generateWifiKey({ length: 100 }).length, 63);
  assert.match(generateBackupCodes({ count: 3 }), /^([2-9A-Z]{4}-[2-9A-Z]{4}\n){2}[2-9A-Z]{4}-[2-9A-Z]{4}$/);
  for (const g of GENERATORS) {
    const opts = Object.fromEntries(g.options.map((o) => [o.key, o.default]));
    assert.ok(g.make(opts).length > 0, g.id);
  }
});

test('every category has unique field keys and an id', () => {
  const ids = new Set();
  for (const c of CATEGORIES) {
    assert.ok(!ids.has(c.id));
    ids.add(c.id);
    const keys = c.fields.map((f) => f.key);
    assert.equal(new Set(keys).size, keys.length);
  }
});

test('splitFields puts secret fields in the secret part', () => {
  const { meta, secret } = splitFields('server', { title: 'VPS', host: '10.0.0.1', password: 'pw', sshKey: 'KEY', notes: 'n' });
  assert.equal(meta.host, '10.0.0.1');
  assert.equal(meta.password, undefined);
  assert.equal(secret.password, 'pw');
  assert.equal(secret.sshKey, 'KEY');
  assert.equal(secret.notes, 'n');
});

test('card details and scans are stored in the secret part', () => {
  const { meta, secret } = splitFields('card', {
    title: 'Travel card',
    cardKind: 'Credit / debit card',
    number: '4111 1111 1111 1111',
    frontImage: 'data:image/jpeg;base64,front',
    backImage: 'data:image/jpeg;base64,back',
  });
  assert.equal(meta.cardKind, 'Credit / debit card');
  assert.equal(meta.number, undefined);
  assert.equal(meta.frontImage, undefined);
  assert.equal(secret.number, '4111 1111 1111 1111');
  assert.equal(secret.frontImage, 'data:image/jpeg;base64,front');
  assert.equal(secret.backImage, 'data:image/jpeg;base64,back');
});

test('custom category inherits base fields', () => {
  const c = getCategory('crypto', [{ id: 'crypto', label: 'Crypto wallets', base: 'apikey' }]);
  assert.equal(c.label, 'Crypto wallets');
  assert.ok(c.fields.some((f) => f.key === 'secret'));
});

test('password generator honours options', () => {
  const p = generatePassword({ length: 40, symbols: false });
  assert.equal(p.length, 40);
  assert.match(p, /^[A-Za-z0-9]+$/);
  assert.match(p, /[a-z]/);
  assert.match(p, /[A-Z]/);
  assert.match(p, /[0-9]/);
  assert.throws(() => generatePassword({ lower: false, upper: false, digits: false, symbols: false }));
  assert.ok(estimateEntropy(generatePassword()) > 100);
});

test('randomInt is in range and roughly uniform', () => {
  const counts = [0, 0, 0];
  for (let i = 0; i < 3000; i++) counts[randomInt(3)]++;
  for (const c of counts) assert.ok(c > 800 && c < 1200);
});

test('passphrase uses the word list', () => {
  const p = generatePassphrase({ words: 6, capitalize: false, number: false });
  const parts = p.split('-');
  assert.equal(parts.length, 6);
  for (const w of parts) assert.ok(WORDS.includes(w));
  assert.ok(WORDS.length >= 400);
});

test('TOTP matches RFC 6238 SHA1 vectors', async () => {
  // Secret "12345678901234567890" in base32
  const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  const uri = `otpauth://totp/x?secret=${secret}&digits=8`;
  assert.equal((await totpCode(uri, 59_000)).code, '94287082');
  assert.equal((await totpCode(uri, 1111111109_000)).code, '07081804');
  assert.equal((await totpCode(uri, 20000000000_000)).code, '65353130');
});

test('search ranks title matches and applies filters', () => {
  const items = [
    { id: '1', meta: { title: 'GitHub', username: 'me@x.com', category: 'login', tags: ['dev'] } },
    { id: '2', meta: { title: 'Prod DB', host: 'github-mirror.internal', category: 'database', tags: [] } },
    { id: '3', meta: { title: 'Twitter', category: 'social', favorite: true, tags: [] } },
  ];
  assert.equal(searchItems(items, 'git')[0].id, '1');
  assert.equal(searchItems(items, 'git', { category: 'database' })[0].id, '2');
  assert.equal(searchItems(items, '', { favorites: true }).length, 1);
  assert.equal(searchItems(items, 'dev').length, 1);
  assert.equal(searchItems(items, 'zzz').length, 0);
});
