import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import encryption from '@caict-bif/bif-encryption';
import { main } from '../dist/cli.js';
import { Bop } from '../dist/bop.js';
import { configSchema } from '../dist/config.js';
import { stringify } from '../dist/core.js';
import { localStateFixture } from './local-state-fixture.mjs';
import { localBopAccountDirectory } from '../dist/keystore-files.js';
import { KeystoreFiles } from '../dist/keystore-files.js';
import { importKeystore } from '../dist/keystore.js';

const key = encryption.privateKeyManagerByKey(encryption.getEncPrivateKeyByRaw(Array(32).fill(21), encryption.CRYPTO_ED25519));
const destination = encryption.privateKeyManagerByKey(encryption.getEncPrivateKeyByRaw(Array(32).fill(22), encryption.CRYPTO_ED25519));
const config = configSchema.parse({ network: { family: 'astron-international', name: 'mock-international' }, bop: { url: 'https://mock.invalid/gateway' } });
const credentials = { apiKey: 'synthetic-workflow-key', apiSecret: 'SYNTHETIC_WORKFLOW_SECRET' };
const transaction = { sourceAddress: key.encAddress, nonce: '1', feeLimitUnits: '1000000', gasPriceUnits: '100', ceilLedgerSeq: '999', domainId: '0', operations: [{ kind: 'transfer', destAddress: destination.encAddress, amountUnits: '100000001' }] };
async function fixture(t, value, responses = {}) {
  const root = await localStateFixture(t);
  const input = join(root, 'input.json');
  const configuration = join(root, 'config.json');
  await writeFile(input, stringify(value));
  await writeFile(configuration, stringify(config));
  const original = globalThis.fetch;
  t.after(() => { globalThis.fetch = original; });
  const calls = [];
  globalThis.fetch = async (url, options) => {
    const name = new URL(url).pathname.split('/').at(-1);
    calls.push({ name, options });
    const response = {
      hello: { network_id: '987', hash_type: 0 },
      getAccount: { error_code: 0, result: { address: key.encAddress, balance: '101000001', priv: { master_weight: 1, thresholds: { tx_threshold: 1 } } } },
      getLedger: { error_code: 0, result: { header: { seq: '123' } } },
      testTransaction: { error_code: 0, result: { txs: [{ gas: '644', actual_fee: '644' }] } },
      ...responses
    }[name];
    assert.notEqual(response, undefined, `Unexpected request ${name}`);
    return typeof response === 'function' ? response(options) : Response.json(response);
  };
  return { args: ['--input', input, '--config', configuration, '--allow-agent-secrets'], calls, root, input };
}
test('BOP prepare CLI evaluates full checked plan but never signs or submits', async (t) => {
  const { args, calls } = await fixture(t, { credentials, publicKey: key.encPublicKey, transaction });
  const result = await main(['bop', 'prepare', ...args]);
  assert.equal(result.status, 'needs_confirmation');
  assert.deepEqual(result.data.transaction, { ...transaction, chainId: '0' });
  assert.equal(result.data.fee.scope, 'documented-projection-not-complete-blob');
  assert.equal(result.data.target.chainId, '0');
  assert.deepEqual(calls.map((c) => c.name), ['hello', 'getAccount', 'getLedger', 'testTransaction']);
  assert.ok(!JSON.stringify(result).includes(credentials.apiSecret));
});
for (const [name, changes, responses, code] of [
  ['permission transaction', { operations: [{ kind: 'set-privilege' }] }, {}, undefined],
  ['wrong chain', { chainId: '988' }, {}, 'NETWORK_MISMATCH'],
  ['zero balance', {}, { getAccount: { error_code: 0, result: { balance: '0' } } }, 'XINGHUO_REQUIRED'],
  ['insufficient funds', {}, { getAccount: { error_code: 0, result: { address: key.encAddress, balance: '1', nonce: '0', auth_transfer: true, priv: { master_weight: 1, thresholds: { tx_threshold: 1 } } } } }, 'BALANCE']
]) test(`BOP prepare rejects ${name} without submission`, async (t) => {
  const { args, calls } = await fixture(t, { credentials, publicKey: key.encPublicKey, transaction: { ...transaction, ...changes } }, responses);
  const result = await main(['bop', 'prepare', ...args]);
  assert.equal(result.status, 'failed');
  if (code) assert.equal(result.error.code, code);
  assert.ok(calls.every((c) => c.name !== 'submitTransaction'));
});

for (const scenario of ['confirmed', 'unknown', 'different-deployment', 'legacy']) test(`BOP local-status CLI ${scenario} preserves submission boundary`, async (t) => {
  const hash = 'a'.repeat(64);
  const responses = { getTransactionHistory: scenario === 'unknown' ? { error_code: 4 } : { error_code: 0, result: { transactions: [{ hash, ledger_seq: '125', error_code: 0 }] } } };
  const { args, calls } = await fixture(t, { credentials, sourceAddress: key.encAddress, hash }, responses);
  const target = new Bop(config, credentials).target();
  if (scenario === 'legacy') target.chainId = '987';
  const account = createHash('sha256').update(stringify({ family: 'astron-international', chainId: target.chainId, sourceAddress: key.encAddress, domainId: '0' })).digest('hex');
  const directory = await localBopAccountDirectory(account);
  if (scenario === 'different-deployment') target.endpoint = 'https://other.invalid/gateway';
  const record = { version: 1, target, sourceAddress: key.encAddress, domainId: '0', hash, createdAt: new Date().toISOString(), status: 'indeterminate' };
  const file = join(directory, `${hash}.json`);
  await writeFile(file, stringify(record), { mode: 0o600 });
  const before = await readFile(file, 'utf8');
  const result = await main(['bop', 'local-status', ...args]);
  if (scenario === 'different-deployment') {
    assert.equal(result.status, 'failed');
    assert.equal(result.error.code, 'JOURNAL');
    assert.equal(calls.length, 0);
  } else {
    assert.equal(result.status, scenario === 'unknown' ? 'indeterminate' : 'ok');
    assert.deepEqual(calls.map((c) => c.name), ['hello', 'getTransactionHistory']);
  }
  if (scenario === 'unknown' || scenario === 'different-deployment') assert.equal(await readFile(file, 'utf8'), before);
  else assert.equal(JSON.parse(await readFile(file, 'utf8')).status, 'ok');
});

test('BOP workflow CLI requires scoped secret consent', async () => {
  for (const command of ['prepare', 'local-status', 'execute']) await assert.rejects(main(['bop', command]), { code: 'AGENT_SECRET_CONSENT' });
});

for (const scenario of ['accepted', 'profile', 'timeout', '401', 'wrong-password', 'missing-confirmation', 'false-confirmation', 'string-confirmation', 'changed-fee', 'changed-target', 'changed-transaction', 'extra-secret']) test(`BOP execute CLI ${scenario}`, async (t) => {
  const profile = scenario === 'profile';
  const auth = { credentials, ...(profile && { credentialRef: 'project' }) };
  const state = await fixture(t, { ...auth, publicKey: key.encPublicKey, transaction }, {
    getTransactionHistory: () => Response.json({ error_code: 0, result: { transactions: [{ hash: prepared.hash, ledger_seq: '125', error_code: 0 }] } }),
    submitTransaction: (options) => {
      const body = JSON.parse(options.body);
      assert.ok(body.items[0].signatures[0].sign_data);
      if (scenario === 'timeout') throw new Error('synthetic transport failure');
      if (scenario === '401') return new Response('', { status: 401 });
      return Response.json({ success_count: 1, results: [{ error_code: 0, hash: prepared.hash }] });
    }
  });
  if (profile) {
    const identity = { id: 'dev', role: 'developer', publicKey: key.encPublicKey, credentialRef: 'project' };
    await writeFile(join(state.root, 'config.json'), stringify({ nodes: [{ id: 'east', environment: 'testnet', config, identities: [identity] }] }));
    state.args.push('--node', 'east', '--identity', 'dev');
  }
  const result = await main(['bop', 'prepare', ...state.args, '--output', join(state.root, 'plan.json')]);
  const { confirmationDigest, ...prepared } = result.data;
  const password = 'SYNTHETIC_EXECUTE_PASSWORD';
  const accepted = scenario === 'accepted' || profile;
  if (accepted || ['timeout', '401', 'wrong-password'].includes(scenario)) {
    const created = importKeystore(key.encPrivateKey, password);
    await new KeystoreFiles().save(created.keystore, key.encPublicKey);
  }
  const request = { ...auth, planFile: join(state.root, 'plan.json'), password, confirmation: { confirmed: true, planDigest: confirmationDigest } };
  if (scenario === 'wrong-password') request.password = 'SYNTHETIC_WRONG_PASSWORD';
  if (scenario === 'missing-confirmation') delete request.confirmation;
  if (scenario === 'false-confirmation') request.confirmation.confirmed = false;
  if (scenario === 'string-confirmation') request.confirmation.confirmed = 'true';
  if (scenario === 'extra-secret') request.privateKey = key.encPrivateKey;
  if (scenario === 'changed-fee') prepared.fee.actualFeeUnits = '645';
  if (scenario === 'changed-target') prepared.target.endpoint = 'https://other.invalid';
  if (scenario === 'changed-transaction') prepared.transaction.operations[0].amountUnits = '100000000';
  await writeFile(request.planFile, stringify(prepared));
  await writeFile(state.input, stringify(request));
  state.calls.length = 0;
  const executed = await main(['bop', 'execute', ...state.args]);
  const submitted = accepted || ['timeout', '401'].includes(scenario);
  assert.equal(executed.status, accepted ? 'pending' : submitted ? 'indeterminate' : 'failed');
  assert.equal(state.calls.filter((call) => call.name === 'submitTransaction').length, submitted ? 1 : 0);
  assert.ok(!stringify(executed).includes(password));
  assert.ok(!stringify(executed).includes(key.encPrivateKey));
  if (!submitted && scenario !== 'wrong-password') assert.equal(state.calls.length, 0);
  if (submitted) {
    const record = JSON.parse(await readFile(executed.data.recordPath, 'utf8'));
    assert.equal(record.status, executed.status);
    const replay = await main(['bop', 'execute', ...state.args]);
    assert.equal(replay.error.code, 'ACCOUNT_PENDING');
    assert.equal(state.calls.filter((call) => call.name === 'submitTransaction').length, 1);
    if (accepted) {
      await writeFile(state.input, stringify({ ...auth, sourceAddress: key.encAddress, hash: prepared.hash }));
      const final = await main(['bop', 'local-status', ...state.args]);
      assert.equal(final.status, 'ok');
      assert.equal(JSON.parse(await readFile(executed.data.recordPath, 'utf8')).status, 'ok');
      assert.equal(state.calls.filter((call) => call.name === 'submitTransaction').length, 1);
    }
  }
});
