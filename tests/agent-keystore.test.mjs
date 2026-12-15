import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile, writeFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import encryption from '@caict-bif/bif-encryption';
import { main } from '../dist/cli.js';
import { localStateFixture } from './local-state-fixture.mjs';

const password = 'SYNTHETIC_CLI_PASSWORD';
const newPassword = 'SYNTHETIC_CLI_NEW_PASSWORD';
async function invoke(root, command, value, consent = true) {
  const input = join(root, 'synthetic-input.json');
  await writeFile(input, JSON.stringify(value));
  return main(['keystore', command, '--input', input, ...(consent ? ['--allow-agent-secrets'] : [])]);
}
function noSecrets(result, secrets) {
  const output = JSON.stringify(result);
  for (const secret of secrets) assert.ok(!output.includes(secret));
  assert.ok(!output.includes('cypher_text'));
}

for (const [algorithm, crypto] of [['ED25519', encryption.CRYPTO_ED25519], ['SM2', encryption.CRYPTO_SM2]]) {
  test(`agent Keystore ${algorithm} import, inspect and file rekey preserve identity without secret output`, async (t) => {
    const root = await localStateFixture(t);
    const privateKey = encryption.getEncPrivateKeyByRaw(Array(32).fill(17), crypto);
    const imported = await invoke(root, 'import', { privateKey, password });
    assert.equal(imported.status, 'ok');
    assert.equal(imported.data.identity.algorithm, algorithm);
    assert.equal(imported.data.activated, false);
    assert.equal(imported.data.balanceChecked, false);
    assert.equal(imported.data.identityVerified, false);
    const { publicKey } = imported.data.identity;
    const before = await readFile(imported.data.file, 'utf8');
    assert.equal(encryption.getPrivateKeyByKeystore(JSON.parse(before), password), privateKey);
    const inspected = await invoke(root, 'inspect', { publicKey }, false);
    assert.equal(inspected.status, 'ok');
    assert.equal(inspected.data.identityVerified, false);
    assert.equal(inspected.data.encryptedFileChecked, true);
    const duplicate = await invoke(root, 'import', { privateKey, password });
    assert.equal(duplicate.status, 'failed');
    const wrong = await invoke(root, 'rekey', { publicKey, oldPassword: 'SYNTHETIC_WRONG', newPassword });
    assert.equal(wrong.error.code, 'KEYSTORE_UNLOCK');
    assert.equal(await readFile(imported.data.file, 'utf8'), before);
    const changed = await invoke(root, 'rekey', { publicKey, oldPassword: password, newPassword });
    assert.equal(changed.status, 'ok');
    assert.equal(changed.data.identityVerified, true);
    const after = JSON.parse(await readFile(imported.data.file, 'utf8'));
    assert.equal(encryption.getPrivateKeyByKeystore(after, newPassword), privateKey);
    assert.throws(() => encryption.getPrivateKeyByKeystore(after, password));
    assert.equal((await readdir(join(root, 'astron-skill', 'keystores'))).length, 1);
    for (const result of [imported, inspected, duplicate, wrong, changed]) noSecrets(result, [privateKey, password, newPassword, 'SYNTHETIC_WRONG', after.cypher_text]);
  });

  test(`agent Keystore ${algorithm} create saves only encrypted identity without network`, async (t) => {
    const root = await localStateFixture(t);
    const original = globalThis.fetch;
    t.after(() => { globalThis.fetch = original; });
    globalThis.fetch = () => { assert.fail('must not request'); };
    const result = await invoke(root, 'create', { algorithm, password });
    assert.equal(result.status, 'ok');
    assert.equal(result.data.identity.algorithm, algorithm);
    const store = JSON.parse(await readFile(result.data.file, 'utf8'));
    const key = encryption.getPrivateKeyByKeystore(store, password);
    assert.equal(encryption.getEncPublicKey(key), result.data.identity.publicKey);
    noSecrets(result, [key, password, store.cypher_text]);
  });
}

test('Keystore CLI requires scoped consent before input and rejects unsupported signing', async () => {
  for (const command of ['create', 'import', 'rekey']) await assert.rejects(main(['keystore', command, '--input', 'nonexistent.json']), { code: 'AGENT_SECRET_CONSENT' });
  for (const command of ['sign', 'submit', 'inspect']) await assert.rejects(main(['keystore', command, '--allow-agent-secrets']), { code: 'SECRET_SCOPE' });
});

test('Keystore invalid parameters cannot select arbitrary storage or emit secrets', async (t) => {
  const root = await localStateFixture(t);
  for (const [command, value] of [
    ['create', { algorithm: 'RSA', password }],
    ['create', { algorithm: 'SM2', password: '' }],
    ['create', { algorithm: 'ED25519', password, directory: root }],
    ['import', { privateKey: 'SYNTHETIC_INVALID_KEY', password }],
    ['rekey', { publicKey: 'SYNTHETIC_INVALID_PUBLIC_KEY', oldPassword: password, newPassword }]
  ]) {
    const result = await invoke(root, command, value);
    assert.equal(result.status, 'failed');
    noSecrets(result, [password, newPassword, 'SYNTHETIC_INVALID_KEY', 'SYNTHETIC_INVALID_PUBLIC_KEY']);
  }
  assert.deepEqual(await readdir(root), ['synthetic-input.json']);
  for (const field of ['oldPassword', 'newPassword']) await assert.rejects(invoke(root, 'inspect', { publicKey: 'invalid', [field]: password }, false), { code: 'SECRET_INPUT' });
});
