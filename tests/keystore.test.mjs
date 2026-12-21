import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import encryption from '@caict-bif/bif-encryption';
import { createKeystore, importKeystore, rekeyKeystore, signKeystoreTransaction, signKeystoreDidChallenge } from '../dist/keystore.js';
import { buildTransaction } from '../dist/transactions.js';
import { verifySignature } from '../dist/offline.js';

const secret = 'SYNTHETIC_PASSWORD_ONLY';
const nextSecret = 'SYNTHETIC_REPLACEMENT_PASSWORD';
const source = encryption.privateKeyManagerByKey(encryption.getEncPrivateKeyByRaw(Array(32).fill(9), encryption.CRYPTO_ED25519));
const destination = encryption.generate();
const plan = { sourceAddress: source.encAddress, nonce: '1', feeLimitUnits: '100000', gasPriceUnits: '100', ceilLedgerSeq: '999', chainId: '99', domainId: '0', operations: [{ kind: 'transfer', destAddress: destination.encAddress, amountUnits: '1' }] };
const built = buildTransaction(plan);

for (const [name, crypto] of [['ED25519', encryption.CRYPTO_ED25519], ['SM2', encryption.CRYPTO_SM2]]) test(`Keystore ${name} creation/import/rekey/signing uses public library format`, () => {
  const key = encryption.getEncPrivateKeyByRaw(Array(32).fill(9), crypto);
  const imported = importKeystore(key, secret);
  assert.equal(imported.identity.algorithm, name);
  assert.equal(imported.keystore.address, imported.identity.address);
  assert.equal(imported.activated, false);
  assert.equal(imported.balanceChecked, false);
  assert.deepEqual(Object.keys(imported.keystore).sort(), ['address', 'aesctr_iv', 'cypher_text', 'scrypt_params', 'version']);
  assert.deepEqual({ ...imported.keystore.scrypt_params, salt: undefined }, { n: 16384, r: 8, p: 1, salt: undefined });
  assert.ok(!JSON.stringify(imported).includes(key));
  assert.ok(!JSON.stringify(imported).includes(secret));
  assert.equal(encryption.getPrivateKeyByKeystore(imported.keystore, secret), key);
  const generated = createKeystore(name, secret);
  assert.equal(generated.identity.algorithm, name);
  assert.notEqual(generated.identity.address, imported.identity.address);
  assert.equal(encryption.getEncPublicKey(encryption.getPrivateKeyByKeystore(generated.keystore, secret)), generated.identity.publicKey);
  const before = structuredClone(imported.keystore);
  const changed = rekeyKeystore(imported.keystore, secret, nextSecret, imported.identity.publicKey);
  assert.deepEqual(imported.keystore, before);
  assert.equal(changed.identity.publicKey, imported.identity.publicKey);
  assert.notEqual(changed.keystore.cypher_text, imported.keystore.cypher_text);
  assert.equal(encryption.getPrivateKeyByKeystore(changed.keystore, nextSecret), key);
  assert.throws(() => encryption.getPrivateKeyByKeystore(changed.keystore, secret));
  const transaction = buildTransaction({ ...plan, sourceAddress: imported.identity.address });
  const signature = signKeystoreTransaction(imported.keystore, secret, imported.identity.publicKey, transaction.blob, transaction.transaction);
  assert.equal(verifySignature(transaction.blob, signature, imported.identity.publicKey), true);
});

test('wrong password and corrupted ciphertext/IV/salt never yield a signature or raw error', () => {
  const imported = importKeystore(source.encPrivateKey, secret);
  const flip = (hex) => `${hex[0] === '0' ? '1' : '0'}${hex.slice(1)}`;
  for (const [store, password] of [
    [imported.keystore, 'SYNTHETIC_WRONG_PASSWORD'],
    [{ ...imported.keystore, cypher_text: flip(imported.keystore.cypher_text) }, secret],
    [{ ...imported.keystore, aesctr_iv: flip(imported.keystore.aesctr_iv) }, secret],
    [{ ...imported.keystore, scrypt_params: { ...imported.keystore.scrypt_params, salt: flip(imported.keystore.scrypt_params.salt) } }, secret]
  ]) assert.throws(() => signKeystoreTransaction(store, password, source.encPublicKey, built.blob, plan), (error) => {
    assert.equal(error.code, 'KEYSTORE_UNLOCK');
    assert.ok(!error.message.includes('SYNTHETIC'));
    assert.ok(!error.message.includes(source.encPrivateKey));
    return true;
  });
});

test('pinned public key prevents address substitution and plugin-address omission confusion', () => {
  const imported = importKeystore(source.encPrivateKey, secret);
  assert.throws(() => signKeystoreTransaction({ ...imported.keystore, address: destination.encAddress }, secret, source.encPublicKey, built.blob, plan), { code: 'KEYSTORE_IDENTITY' });
  assert.throws(() => signKeystoreTransaction(imported.keystore, secret, destination.encPublicKey, built.blob, plan), { code: 'KEYSTORE_IDENTITY' });
  const pluginShape = encryption.setSkeyStore(source.encPrivateKey, secret);
  assert.equal(pluginShape.address, undefined);
  assert.ok(signKeystoreTransaction(pluginShape, secret, source.encPublicKey, built.blob, plan));
  const other = buildTransaction({ ...plan, sourceAddress: destination.encAddress });
  assert.throws(() => signKeystoreTransaction({ ...pluginShape, address: destination.encAddress }, secret, destination.encPublicKey, other.blob, other.transaction), { code: 'KEYSTORE_UNLOCK' });
});

test('bounded custom scrypt and legacy version labels retain the same format', () => {
  for (const [n, version] of [[16384, 3], [32768, 65536], [65536, 2]]) {
    const store = encryption.generateKeyStore(source.encPrivateKey, secret, n, 8, 1, version);
    assert.ok(signKeystoreTransaction(store, secret, source.encPublicKey, built.blob, plan));
  }
});

test('unsafe KDF cost and unsupported shapes fail before decryption', () => {
  const store = importKeystore(source.encPrivateKey, secret).keystore;
  for (const changed of [
    { ...store, scrypt_params: { ...store.scrypt_params, n: 2 } },
    { ...store, scrypt_params: { ...store.scrypt_params, n: 1073741824 } },
    { ...store, scrypt_params: { ...store.scrypt_params, p: 1000000000 } },
    { ...store, scrypt_params: { ...store.scrypt_params, r: 0 } },
    { ...store, scrypt_params: { ...store.scrypt_params, salt: '00' } },
    { ...store, aesctr_iv: '00' }, { ...store, cypher_text: 'f' },
    { ...store, crypto: {} }, { ...store, version: 0 }, { ...store, extra: 'SYNTHETIC_SECRET' }
  ]) assert.throws(() => signKeystoreTransaction(changed, secret, source.encPublicKey, built.blob, plan), { code: 'KEYSTORE_FORMAT' });
});

test('unknown or altered transactions cannot use Keystore signing as a blind-signing bypass', () => {
  const store = importKeystore(source.encPrivateKey, secret).keystore;
  assert.throws(() => signKeystoreTransaction(store, secret, source.encPublicKey, '001122', plan));
  assert.throws(() => signKeystoreTransaction(store, secret, source.encPublicKey, built.blob, { ...plan, nonce: '2' }));
  assert.throws(() => signKeystoreTransaction(store, secret, source.encPublicKey, built.blob, { ...plan, operations: [{ kind: 'set-privilege' }] }));
  assert.throws(() => signKeystoreTransaction(store, secret, source.encPublicKey, `${built.blob}a00601`, plan));
});

test('invalid algorithm/key/password produces only controlled errors', () => {
  assert.throws(() => createKeystore('RSA', secret), { code: 'KEYSTORE_ALGORITHM' });
  assert.throws(() => createKeystore('ED25519', ''), { code: 'KEYSTORE_PASSWORD' });
  assert.throws(() => importKeystore('SYNTHETIC_INVALID_KEY', secret), (error) => error.code === 'KEYSTORE_CREATE' && !error.message.includes('SYNTHETIC_INVALID_KEY'));
});

test('identity and inspected transaction signing operate in a network-forbidden subprocess', () => {
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', `
    globalThis.fetch = () => { throw new Error('NETWORK_FORBIDDEN'); };
    globalThis.WebSocket = class { constructor() { throw new Error('NETWORK_FORBIDDEN'); } };
    const { createKeystore, signKeystoreTransaction } = await import('./dist/keystore.js');
    const { buildTransaction } = await import('./dist/transactions.js');
    const created = createKeystore('ED25519', 'SYNTHETIC_PASSWORD');
    const built = buildTransaction({ ...${JSON.stringify(plan)}, sourceAddress: created.identity.address });
    const signature = signKeystoreTransaction(created.keystore, 'SYNTHETIC_PASSWORD', created.identity.publicKey, built.blob, built.transaction);
    console.log(JSON.stringify({ signed: typeof signature === 'string', address: created.identity.address }));
  `], { encoding: 'utf8', cwd: new URL('../', import.meta.url) });
  assert.equal(child.status, 0, child.stderr);
  assert.equal(child.stderr, '');
  assert.equal(JSON.parse(child.stdout).signed, true);
  assert.ok(!child.stdout.includes('SYNTHETIC_PASSWORD'));
});
test('keystore signs only complete DID login challenges', () => {
  const key = encryption.generate();
  const secret = 'SYNTHETIC_DID_PASSWORD';
  const store = importKeystore(key.encPrivateKey, secret).keystore;
  const challenge = '001122aabbcc';
  const signature = signKeystoreDidChallenge(store, secret, key.encPublicKey, challenge);
  assert.equal(encryption.verify(challenge, signature, key.encPublicKey), true);
  for (const invalid of ['', '0', 'abc', 'not-hex', '0011\n']) assert.throws(() => signKeystoreDidChallenge(store, secret, key.encPublicKey, invalid), { code: 'KEYSTORE_CHALLENGE' });
  assert.throws(() => signKeystoreDidChallenge(store, 'SYNTHETIC_WRONG_PASSWORD', key.encPublicKey, challenge), { code: 'KEYSTORE_UNLOCK' });
});
