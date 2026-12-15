import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import encryption from '@caict-bif/bif-encryption';
import { Bop } from '../dist/bop.js';
import { BopTransactions } from '../dist/bop-transactions.js';
import { configSchema } from '../dist/config.js';
import { json } from '../dist/core.js';
import { Http } from '../dist/http.js';
import { buildTransaction, feeProjection } from '../dist/transactions.js';
import { importKeystore, signKeystoreTransaction } from '../dist/keystore.js';
import { localStateFixture } from './local-state-fixture.mjs';
import { localStateDirectory, checkLocalRecord, KeystoreFiles } from '../dist/keystore-files.js';

const privateKey = encryption.getEncPrivateKeyByRaw(Array(32).fill(11), encryption.CRYPTO_ED25519);
const key = encryption.privateKeyManagerByKey(privateKey);
const destination = encryption.privateKeyManagerByKey(encryption.getEncPrivateKeyByRaw(Array(32).fill(12), encryption.CRYPTO_ED25519));
const config = configSchema.parse({ network: { family: 'astron-international', name: 'mock-international', expectedChainId: '987' }, bop: { url: 'https://mock.invalid/gateway' } });
const plan = { sourceAddress: key.encAddress, nonce: '1', feeLimitUnits: '1000000', gasPriceUnits: '100', ceilLedgerSeq: '999', chainId: '0', domainId: '0', operations: [{ kind: 'transfer', destAddress: destination.encAddress, amountUnits: '100000001' }] };
const sign = async (blob) => encryption.sign(blob, privateKey);
const confirm = async () => true;
function fixture(changes = {}, deployment = config) {
  const calls = [];
  const state = {
    hello: { network_id: 987, hash_type: 0 },
    account: { error_code: 0, success: true, result: { address: key.encAddress, balance: '101000001', nonce: 0, auth_transfer: true, priv: { master_weight: 1, thresholds: { tx_threshold: 1 } } } },
    ledger: { error_code: 0, result: { header: { seq: 123 } } },
    fee: { error_code: 0, success: true, result: { txs: [{ gas: 644, actual_fee: 644 }] } },
    history: { error_code: 4 },
    submit: undefined,
    ...changes
  };
  const http = new Http(async (target, options) => {
    const url = new URL(target);
    const name = url.pathname.split('/').at(-1);
    const body = options.body === undefined ? undefined : json.parse(options.body);
    calls.push({ name, url, body, options });
    if (name === 'submitTransaction') {
      if (state.onSubmit) await state.onSubmit(body);
      if (state.submit instanceof Error) throw state.submit;
      const hash = createHash('sha256').update(Buffer.from(body.items[0].transaction_blob, 'hex')).digest('hex');
      return new Response(typeof state.submit === 'string' ? state.submit : json.stringify(state.submit ?? { results: [{ error_code: 0, hash }], success_count: 1 }));
    }
    const response = { hello: state.hello, getAccount: state.account, getLedger: state.ledger, testTransaction: state.fee, getTransactionHistory: state.history }[name];
    assert.notEqual(response, undefined, `Unexpected network call ${name}`);
    return new Response(json.stringify(response));
  });
  const bop = new Bop(deployment, { apiKey: 'synthetic-key', apiSecret: 'SYNTHETIC_SECRET_CANARY' }, http);
  return { calls, state, bop, workflow: new BopTransactions(bop) };
}
async function directory(t) {
  const path = await mkdtemp(join(tmpdir(), 'astron-bop-'));
  t.after(() => rm(path, { recursive: true, force: true }));
  return path;
}
async function files(root) {
  const [account] = await readdir(root);
  const dir = join(root, account);
  return { dir, names: await readdir(dir) };
}

test('fixed local BOP records persist before submission, block replay and reconcile final state', async (t) => {
  await localStateFixture(t);
  const { workflow, calls, state } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  state.onSubmit = async () => {
    const stored = await files(join(localStateDirectory(), 'bop'));
    const record = join(stored.dir, `${prepared.hash}.json`);
    await checkLocalRecord(record);
    await checkLocalRecord(join(stored.dir, 'current.json'));
    assert.equal(JSON.parse(await readFile(record, 'utf8')).status, 'indeterminate');
  };
  const result = await workflow.executeLocal(prepared, confirm, sign);
  assert.equal(result.status, 'pending');
  await assert.rejects(workflow.executeLocal(prepared, confirm, sign), { code: 'ACCOUNT_PENDING' });
  assert.equal(calls.filter((c) => c.name === 'submitTransaction').length, 1);
  state.history = { error_code: 0, result: { transactions: [{ hash: prepared.hash, ledger_seq: '125', error_code: 0 }] } };
  assert.equal((await workflow.statusLocal(key.encAddress, prepared.hash)).status, 'ok');
  await checkLocalRecord(result.data.recordPath);
});

test('fixed local BOP cancellation never signs or submits', async (t) => {
  await localStateFixture(t);
  const { workflow, calls } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  assert.equal((await workflow.executeLocal(prepared, async () => false, async () => { assert.fail('must not sign'); })).status, 'cancelled');
  assert.ok(calls.every((c) => c.name !== 'submitTransaction'));
});

test('fixed Keystore execution signs checked bytes and reconciles without persisting secrets', async (t) => {
  await localStateFixture(t);
  const { workflow, calls, state } = fixture();
  const password = 'SYNTHETIC_FIXED_PASSWORD';
  const { keystore } = importKeystore(privateKey, password);
  await new KeystoreFiles().save(keystore, key.encPublicKey);
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  const result = await workflow.executeKeystoreLocal(prepared, password, async (summary) => {
    assert.deepEqual(summary.transaction, prepared.transaction);
    assert.equal(summary.publicKey, key.encPublicKey);
    assert.equal(summary.target.endpoint, config.bop.url);
    return true;
  });
  assert.equal(result.status, 'pending');
  const persisted = await readFile(result.data.recordPath, 'utf8');
  for (const secret of [privateKey, password, keystore.cypher_text]) assert.ok(!persisted.includes(secret));
  await assert.rejects(workflow.executeKeystoreLocal(prepared, password, confirm), { code: 'ACCOUNT_PENDING' });
  assert.equal(calls.filter((call) => call.name === 'submitTransaction').length, 1);
  state.history = { error_code: 0, result: { transactions: [{ hash: prepared.hash, ledger_seq: '125', error_code: 0 }] } };
  assert.equal((await workflow.statusLocal(key.encAddress, prepared.hash)).status, 'ok');
});

test('fixed Keystore cancellation never loads a missing key and snapshots caller plan', async (t) => {
  await localStateFixture(t);
  const { workflow, calls } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  const execution = workflow.executeKeystoreLocal(prepared, 'unused-synthetic-password', async (summary) => {
    assert.equal(summary.transaction.operations[0].amountUnits, '100000001');
    return false;
  });
  prepared.transaction.operations[0].amountUnits = '0';
  prepared.publicKey = destination.encPublicKey;
  assert.equal((await execution).status, 'cancelled');
  await assert.rejects(readdir(join(localStateDirectory(), 'keystores')), { code: 'ENOENT' });
  assert.ok(calls.every((call) => call.name !== 'submitTransaction'));
});

test('fixed Keystore wrong password leaves no submission record and allows explicit corrected attempt', async (t) => {
  await localStateFixture(t);
  const { workflow, calls } = fixture();
  const password = 'SYNTHETIC_FIXED_PASSWORD';
  const saved = importKeystore(privateKey, password);
  await new KeystoreFiles().save(saved.keystore, key.encPublicKey);
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  await assert.rejects(workflow.executeKeystoreLocal(prepared, 'wrong-synthetic-password', confirm), { code: 'KEYSTORE_UNLOCK' });
  const stored = await files(join(localStateDirectory(), 'bop'));
  assert.deepEqual(stored.names, []);
  assert.ok(calls.every((call) => call.name !== 'submitTransaction'));
  assert.equal((await workflow.executeKeystoreLocal(prepared, password, confirm)).status, 'pending');
  assert.equal(calls.filter((call) => call.name === 'submitTransaction').length, 1);
});

test('fixed Keystore missing selected identity fails without a submission record', async (t) => {
  await localStateFixture(t);
  const { workflow, calls } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  await assert.rejects(workflow.executeKeystoreLocal(prepared, 'synthetic-password', confirm));
  const stored = await files(join(localStateDirectory(), 'bop'));
  assert.deepEqual(stored.names, []);
  assert.ok(calls.every((call) => call.name !== 'submitTransaction'));
});

test('unsafe fixed BOP directory stops before confirmation, signing or further network access', async (t) => {
  await localStateFixture(t);
  const { workflow, calls } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  await mkdir(localStateDirectory(), { mode: 0o755 });
  const count = calls.length;
  await assert.rejects(workflow.executeLocal(prepared, async () => { assert.fail('must not confirm'); }, sign), { code: 'STATE_PERMISSIONS' });
  assert.equal(calls.length, count);
});

test('prepare checks network, exact amounts, main-domain queries and fee projection without submission', async () => {
  const { workflow, calls } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  assert.equal(prepared.blob, buildTransaction(plan).blob);
  assert.equal(prepared.hash, createHash('sha256').update(Buffer.from(prepared.blob, 'hex')).digest('hex'));
  assert.deepEqual(calls.map((call) => call.name), ['hello', 'getAccount', 'getLedger', 'testTransaction']);
  assert.equal(calls[1].url.searchParams.get('domainid'), '0');
  assert.equal(calls[2].url.searchParams.get('domainid'), '0');
  assert.equal(calls[3].body.items[0].signature_number, 1n);
  assert.equal(calls[3].body.items[0].transaction_json.fee_limit, 1000000n);
  assert.equal(prepared.fee.scope, 'documented-projection-not-complete-blob');
});

test('omitted account nonce allows only the first transaction, without auth_transfer', async () => {
  const { workflow, state, calls } = fixture();
  delete state.account.result.nonce;
  delete state.account.result.auth_transfer;
  await assert.rejects(workflow.prepare({ ...plan, nonce: '2' }, key.encPublicKey), { code: 'NONCE_CHANGED' });
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  assert.equal(prepared.transaction.nonce, '1');
  assert.equal(calls.at(-1).body.items[0].transaction_json.nonce, 1n);
  assert.ok(calls.every((call) => call.name !== 'submitTransaction'));
});

test('auth_transfer false does not block the exact next nonce above Number precision', async () => {
  const { workflow, state } = fixture();
  state.account.result.auth_transfer = false;
  state.account.result.nonce = '9007199254740993';
  const prepared = await workflow.prepare({ ...plan, nonce: '9007199254740994' }, key.encPublicKey);
  assert.equal(prepared.transaction.nonce, '9007199254740994');
});

test('URL selects the deployment, not a user chain ID or an observed network ID', async (t) => {
  const root = await directory(t);
  const network = { family: config.network.family, name: config.network.name };
  const first = fixture({ hello: { hash_type: 0 } }, { network, bop: config.bop });
  const second = fixture({}, { network, bop: { url: 'https://mock.invalid/other' } });
  const { chainId, ...input } = plan;
  await assert.rejects(first.workflow.prepare({ ...input, chainId: '987' }, key.encPublicKey), { code: 'NETWORK_MISMATCH' });
  assert.equal(first.calls.length, 0);
  const a = await first.workflow.prepare(input, key.encPublicKey);
  const b = await second.workflow.prepare(input, key.encPublicKey);
  assert.equal(a.transaction.chainId, '0');
  assert.equal(a.blob, buildTransaction(plan).blob);
  assert.equal(a.blob, b.blob);
  assert.notEqual(first.workflow.confirmationDigest(a), second.workflow.confirmationDigest(b));
  const saved = await first.workflow.execute(a, root, confirm, sign);
  second.calls.length = 0;
  await assert.rejects(second.workflow.execute(a, root, confirm, sign), { code: 'PLAN' });
  await assert.rejects(second.workflow.status(saved.data.recordPath), { code: 'JOURNAL' });
  await assert.rejects(second.workflow.execute(b, root, confirm, sign), { code: 'ACCOUNT_PENDING' });
  assert.equal(second.calls.length, 0);
});

test('unresolved legacy network-ID journal still blocks an unpinned account and checks its original network on reconciliation', async (t) => {
  const root = await directory(t);
  const { workflow, calls, state } = fixture({}, { network: { family: config.network.family, name: config.network.name }, bop: config.bop });
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  const target = { ...prepared.target, chainId: '987' };
  const id = createHash('sha256').update(JSON.stringify({ family: config.network.family, chainId: target.chainId, sourceAddress: key.encAddress, domainId: '0' })).digest('hex');
  const dir = join(root, id);
  const hash = 'b'.repeat(64);
  const record = join(dir, `${hash}.json`);
  await mkdir(dir);
  await writeFile(join(dir, 'current.json'), JSON.stringify({ hash }));
  await writeFile(record, JSON.stringify({ version: 1, target, sourceAddress: key.encAddress, domainId: '0', hash, createdAt: new Date().toISOString(), status: 'pending' }));
  calls.length = 0;
  await assert.rejects(workflow.execute(prepared, root, confirm, sign), { code: 'ACCOUNT_PENDING' });
  assert.equal(calls.length, 0);
  state.hello.network_id = 988;
  await assert.rejects(workflow.status(record), { code: 'NETWORK_MISMATCH' });
  assert.deepEqual(calls.map((c) => c.name), ['hello']);
  state.hello.network_id = 987;
  state.history = { error_code: 0, result: { transactions: [{ hash, ledger_seq: 125, error_code: 0 }] } };
  assert.equal((await workflow.status(record)).status, 'ok');
  assert.equal((await workflow.execute(prepared, root, confirm, sign)).status, 'pending');
});

test('BOP nonboolean confirmation never signs, journals or submits', async (t) => {
  const root = await directory(t);
  const { workflow, calls } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  for (const answer of ['true', 1, {}, undefined]) {
    assert.equal((await workflow.execute(prepared, root, async () => answer, async () => { assert.fail('must not sign'); })).status, 'cancelled');
  }
  const stored = await files(root);
  assert.deepEqual(stored.names, []);
  assert.ok(calls.every((call) => call.name !== 'submitTransaction'));
});

for (const [name, mutate, code] of [
  ['wrong network', (s) => { s.hello.network_id = 988; }, 'NETWORK_MISMATCH'],
  ['hello error despite matching ID', (s) => { s.hello.success = false; }, 'NETWORK_QUERY'],
  ['SM3 hash profile', (s) => { s.hello.hash_type = 1; }, 'HASH_TYPE'],
  ['missing hash profile', (s) => { delete s.hello.hash_type; }, 'INTEGER'],
  ['zero balance', (s) => { s.account.result.balance = 0; }, 'XINGHUO_REQUIRED'],
  ['balance one unit short', (s) => { s.account.result.balance = '101000000'; }, 'BALANCE'],
  ['failed account query', (s) => { s.account.error_code = 4; }, 'ACCOUNT_QUERY'],
  ['missing balance', (s) => { delete s.account.result.balance; }, 'XINGHUO_REQUIRED'],
  ['different account', (s) => { s.account.result.address = destination.encAddress; }, 'ACCOUNT_QUERY'],
  ['wrong response domain', (s) => { s.account.result.domainid = '1'; }, 'ACCOUNT_QUERY'],
  ['null nonce', (s) => { s.account.result.nonce = null; }, 'INTEGER'],
  ['empty nonce', (s) => { s.account.result.nonce = ''; }, 'INTEGER'],
  ['negative nonce', (s) => { s.account.result.nonce = -1; }, 'INTEGER'],
  ['nonce mismatch', (s) => { s.account.result.nonce = 1; }, 'NONCE_CHANGED'],
  ['insufficient signer weight', (s) => { s.account.result.priv.master_weight = 0; }, 'SIGNER_WEIGHT'],
  ['zero threshold', (s) => { s.account.result.priv.thresholds.tx_threshold = 0; }, 'SIGNER_WEIGHT'],
  ['custom signer', (s) => { s.account.result.priv.signers = [{ address: destination.encAddress, weight: 1 }]; }, 'SIGNER_SCOPE'],
  ['custom operation threshold', (s) => { s.account.result.priv.thresholds.type_thresholds = [{ type: 7, threshold: 2 }]; }, 'SIGNER_SCOPE'],
  ['ledger ceiling reached', (s) => { s.ledger.result.header.seq = 999; }, 'TRANSACTION_EXPIRED'],
  ['ledger query failed', (s) => { s.ledger.error_code = 1; }, 'LEDGER_QUERY'],
  ['fee limit exceeded', (s) => { s.fee.result.txs[0].actual_fee = 1000001; }, 'FEE_LIMIT'],
  ['failed simulation', (s) => { s.fee.success = false; }, 'FEE_QUERY'],
  ['nested simulation error', (s) => { s.fee.result.txs[0].error_code = 151; }, 'FEE_QUERY'],
  ['nested simulation description', (s) => { s.fee.result.txs[0].error_desc = 'failed'; }, 'FEE_QUERY'],
  ['empty simulation', (s) => { s.fee.result.txs = []; }, 'FEE_QUERY']
]) test(`preflight blocks ${name} without submitting`, async () => {
  const { workflow, calls, state } = fixture();
  mutate(state);
  await assert.rejects(workflow.prepare(plan, key.encPublicKey), (error) => error.code === code);
  assert.ok(calls.every((call) => call.name !== 'submitTransaction'));
});

test('unsupported domains, metadata deletion and signer fail before any request', async () => {
  const { workflow, calls } = fixture();
  await assert.rejects(workflow.prepare({ ...plan, domainId: '1' }, key.encPublicKey), (error) => error.code === 'FEE_SCOPE');
  await assert.rejects(workflow.prepare({ ...plan, operations: [{ kind: 'set-metadata', key: 'x', value: '', version: '0', deleteFlag: true }] }, key.encPublicKey), (error) => error.code === 'FEE_SCOPE');
  await assert.rejects(workflow.prepare(plan, destination.encPublicKey), (error) => error.code === 'SIGNER');
  assert.equal(calls.length, 0);
});

test('contract estimate accepts only a trailing log from the called contract without fees', async () => {
  const { workflow, state } = fixture();
  const call = { ...plan, operations: [{ kind: 'contract-call', destAddress: destination.encAddress, input: '6000', amountUnits: '0' }] };
  const topic = 'ab'.repeat(32);
  const op = { type: 8, log: { topic, topics: [topic], datas: ['00'.repeat(32)] } };
  const transaction = { source_address: destination.encAddress, operations: [op], nonce: 1, nonce_type: 0, max_ledger_seq: 0 };
  const txs = state.fee.result.txs;
  txs.push({ transaction_env: { transaction } });
  assert.equal((await workflow.prepare(call, key.encPublicKey)).fee.actualFeeUnits, '644');
  await assert.rejects(workflow.prepare(plan, key.encPublicKey));
  for (const change of [{ source_address: key.encAddress }, { operations: [op, op] }, { operations: [{ ...op, type: 7 }] }]) {
    txs[1] = { transaction_env: { transaction: { ...transaction, ...change } } };
    await assert.rejects(workflow.prepare(call, key.encPublicKey));
  }
  txs.splice(0, 2, { transaction_env: { transaction } });
  await assert.rejects(workflow.prepare(call, key.encPublicKey));
});

test('EVM deployment simulation requires matching VM and 24-byte address metadata', async () => {
  const { workflow, state } = fixture();
  const deploy = { ...plan, operations: [{ kind: 'contract-deploy', contractType: 'evm', payload: '6000', initBalanceUnits: '0', initInput: '' }] };
  const item = state.fee.result.txs[0];
  const meta = { contract_address: destination.encAddress, contract_evm_address: 'ab'.repeat(24), operation_index: 0, vm_type: 1 };
  item.error_desc = JSON.stringify([meta]);
  await workflow.prepare(deploy, key.encPublicKey);
  await assert.rejects(workflow.prepare(plan, key.encPublicKey), { code: 'FEE_QUERY' });
  for (const change of [{ vm_type: 0 }, { operation_index: 1 }, { contract_address: 'bad' }, { contract_evm_address: 'ab'.repeat(20) }, { error: 'failed' }]) {
    item.error_desc = JSON.stringify([{ ...meta, ...change }]);
    await assert.rejects(workflow.prepare(deploy, key.encPublicKey), { code: 'FEE_QUERY' });
  }
});

test('JS deployment simulation accepts only matching deployment metadata', async () => {
  const { workflow, state } = fixture();
  const deploy = { ...plan, operations: [{ kind: 'contract-deploy', contractType: 'javascript', payload: 'function main() {}', initBalanceUnits: '0', initInput: '' }] };
  const item = state.fee.result.txs[0];
  const meta = { contract_address: destination.encAddress, operation_index: 0, vm_type: 0 };
  item.error_desc = JSON.stringify([meta]);
  await workflow.prepare(deploy, key.encPublicKey);
  await assert.rejects(workflow.prepare(plan, key.encPublicKey), { code: 'FEE_QUERY' });
  for (const change of [{ vm_type: 1 }, { operation_index: 1 }, { contract_address: 'bad' }, { error: 'failed' }]) {
    item.error_desc = JSON.stringify([{ ...meta, ...change }]);
    await assert.rejects(workflow.prepare(deploy, key.encPublicKey), { code: 'FEE_QUERY' });
  }
});

test('outgoing totals include transfer, call, activation, deployment plus full fee cap', async () => {
  const { workflow, state } = fixture();
  const value = { ...plan, operations: [
    { kind: 'transfer', destAddress: destination.encAddress, amountUnits: '1' },
    { kind: 'contract-call', destAddress: destination.encAddress, amountUnits: '2', input: '{}' },
    { kind: 'account-activate', destAddress: destination.encAddress, initBalanceUnits: '3' },
    { kind: 'contract-deploy', contractType: 'javascript', payload: 'function main() {}', initBalanceUnits: '4', initInput: '' },
    { kind: 'set-metadata', key: 'x', value: '', version: '0', deleteFlag: false }
  ] };
  state.account.result.balance = '1000010';
  await workflow.prepare(value, key.encPublicKey);
  state.account.result.balance = '1000009';
  await assert.rejects(workflow.prepare(value, key.encPublicKey), (error) => error.code === 'BALANCE');
});

test('fee projection retains int64 values, operation order, fixed privileges and excludes undocumented network fields', async () => {
  const tx = feeProjection({ ...plan, nonce: '9007199254740993', operations: [
    { kind: 'account-activate', destAddress: destination.encAddress, initBalanceUnits: '9007199254740993' },
    { kind: 'contract-deploy', contractType: 'evm', payload: '00', initBalanceUnits: '0', initInput: '01' },
    { kind: 'set-metadata', key: 'x', value: 'y', version: '9007199254740993', deleteFlag: false },
    { kind: 'contract-call', destAddress: destination.encAddress, amountUnits: '1', input: '{}' }
  ] });
  const decoded = json.parse(json.stringify(tx));
  assert.equal(decoded.nonce, 9007199254740993n);
  assert.equal(decoded.operations[0].create_account.init_balance, 9007199254740993n);
  assert.equal(decoded.operations[0].create_account.priv.master_weight, 1n);
  assert.equal(decoded.operations[1].create_account.priv.master_weight, 0n);
  assert.equal(decoded.operations[1].create_account.contract.type, 1n);
  assert.equal(decoded.operations[2].set_metadata.version, 9007199254740993n);
  assert.equal(decoded.operations[3].pay_coin.input, '{}');
  assert.equal(tx.chain_id, undefined);
  assert.equal(tx.domain_id, undefined);
});

test('accepted submission is pending, journal exists before send and contains no credentials or signature', async (t) => {
  const root = await directory(t);
  const { workflow, state, calls } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  state.onSubmit = async () => {
    const { dir, names } = await files(root);
    assert.ok(names.includes(`${prepared.hash}.json`));
    assert.equal(JSON.parse(await readFile(join(dir, `${prepared.hash}.json`), 'utf8')).status, 'indeterminate');
    assert.equal(JSON.parse(await readFile(join(dir, 'current.json'), 'utf8')).hash, prepared.hash);
  };
  const result = await workflow.execute(prepared, root, async (summary) => {
    assert.match(summary.warning, /not a complete simulation/);
    summary.transaction.operations[0].amountUnits = '999';
    return true;
  }, sign);
  assert.equal(result.status, 'pending');
  assert.equal(calls.filter((call) => call.name === 'submitTransaction').length, 1);
  const persisted = await readFile(result.data.recordPath, 'utf8');
  assert.equal(JSON.parse(persisted).status, 'pending');
  assert.deepEqual(Object.keys(JSON.parse(persisted)).sort(), ['version', 'target', 'sourceAddress', 'domainId', 'hash', 'createdAt', 'status'].sort());
  for (const secret of [privateKey, 'SYNTHETIC_SECRET_CANARY', 'sign_data', 'apiKey', 'apiSecret']) assert.ok(!persisted.includes(secret));
  const { names } = await files(root);
  assert.ok(!names.some((name) => name.endsWith('.tmp') || name.endsWith('.lock')));
});

test('declining confirmation does not sign, submit or create a transaction record', async (t) => {
  const root = await directory(t);
  const { workflow, calls } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  const result = await workflow.execute(prepared, root, async () => false, async () => assert.fail('must not sign'));
  assert.equal(result.status, 'cancelled');
  assert.deepEqual((await files(root)).names, []);
  assert.ok(calls.every((call) => call.name !== 'submitTransaction'));
});

test('Keystore signer integrates with guarded submission without persisting secrets or replaying', async (t) => {
  const root = await directory(t);
  const { workflow, calls } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  const secret = 'SYNTHETIC_KEYSTORE_PASSWORD';
  const { keystore } = importKeystore(privateKey, secret);
  const signer = async (blob) => signKeystoreTransaction(keystore, secret, key.encPublicKey, blob, prepared.transaction);
  const result = await workflow.execute(prepared, root, confirm, signer);
  assert.equal(result.status, 'pending');
  const persisted = await readFile(result.data.recordPath, 'utf8');
  for (const value of [privateKey, secret, keystore.cypher_text]) assert.ok(!persisted.includes(value));
  await assert.rejects(workflow.execute(prepared, root, confirm, signer), { code: 'ACCOUNT_PENDING' });
  assert.equal(calls.filter((call) => call.name === 'submitTransaction').length, 1);
});

test('wrong Keystore password stops before submission and leaves no operation record', async (t) => {
  const root = await directory(t);
  const { workflow, calls } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  const { keystore } = importKeystore(privateKey, 'SYNTHETIC_KEYSTORE_PASSWORD');
  await assert.rejects(workflow.execute(prepared, root, confirm, async (blob) => signKeystoreTransaction(keystore, 'SYNTHETIC_WRONG_PASSWORD', key.encPublicKey, blob, prepared.transaction)), { code: 'KEYSTORE_UNLOCK' });
  assert.deepEqual((await files(root)).names, []);
  assert.ok(calls.every((call) => call.name !== 'submitTransaction'));
});

test('nonce changed during confirmation is caught before journaling or submission', async (t) => {
  const root = await directory(t);
  const { workflow, state, calls } = fixture();
  delete state.account.result.nonce;
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  await assert.rejects(workflow.execute(prepared, root, async () => { state.account.result.nonce = 1; return true; }, sign), (error) => error.code === 'NONCE_CHANGED');
  assert.deepEqual((await files(root)).names, []);
  assert.ok(calls.every((call) => call.name !== 'submitTransaction'));
});

test('fee changes require reprepare before confirmation or signing', async (t) => {
  const root = await directory(t);
  const { workflow, state } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  state.fee.result.txs[0].actual_fee = 645;
  await assert.rejects(workflow.execute(prepared, root, async () => assert.fail('must not confirm'), sign), (error) => error.code === 'FEE_CHANGED');
});

test('wrong-byte signature is rejected without submission', async (t) => {
  const root = await directory(t);
  const { workflow, calls } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  await assert.rejects(workflow.execute(prepared, root, confirm, async () => encryption.sign('00', privateKey)), (error) => error.code === 'SIGNATURE');
  assert.deepEqual((await files(root)).names, []);
  assert.ok(calls.every((call) => call.name !== 'submitTransaction'));
});

for (const [name, submit] of [
  ['timeout', new Error('SYNTHETIC_SECRET_CANARY')],
  ['invalid JSON', 'not-json'],
  ['unknown shape', {}],
  ['duplicate', { results: [{ error_code: 1315 }], success_count: 0 }],
  ['queue', { results: [{ error_code: 1311 }], success_count: 0 }],
  ['wrong hash', { results: [{ error_code: 0, hash: 'a'.repeat(64) }], success_count: 1 }],
  ['rejection', { results: [{ error_code: 99, error_desc: 'SYNTHETIC_SECRET_CANARY' }], success_count: 0 }]
]) test(`submission ${name} keeps indeterminate record and never replays`, async (t) => {
  const root = await directory(t);
  const { workflow, calls } = fixture({ submit });
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  const result = await workflow.execute(prepared, root, confirm, sign);
  assert.equal(result.status, 'indeterminate');
  assert.equal(JSON.parse(await readFile(result.data.recordPath, 'utf8')).status, 'indeterminate');
  assert.ok(!JSON.stringify(result).includes('CANARY'));
  await assert.rejects(workflow.execute(prepared, root, confirm, sign), (error) => error.code === 'ACCOUNT_PENDING');
  assert.equal(calls.filter((call) => call.name === 'submitTransaction').length, 1);
});

test('same-account executions are serialized across workflow instances', async (t) => {
  const root = await directory(t);
  const { workflow, bop } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  let entered;
  let release;
  const waiting = new Promise((resolve) => { entered = resolve; });
  const resume = new Promise((resolve) => { release = resolve; });
  const first = workflow.execute(prepared, root, async () => { entered(); await resume; return false; }, sign);
  await waiting;
  await assert.rejects(new BopTransactions(bop).execute(prepared, root, confirm, sign), (error) => error.code === 'ACCOUNT_BUSY');
  release();
  assert.equal((await first).status, 'cancelled');
});

test('another endpoint or display name on the same chain cannot bypass an unresolved account record', async (t) => {
  const root = await directory(t);
  const { workflow } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  await workflow.execute(prepared, root, confirm, sign);
  const aliasConfig = configSchema.parse({ ...config, network: { ...config.network, name: 'another-display-name' }, bop: { url: 'https://alias.invalid/gateway' } });
  const http = new Http(async () => assert.fail('unresolved record must block before any network call'));
  const alias = new BopTransactions(new Bop(aliasConfig, { apiKey: 'synthetic-key' }, http));
  await assert.rejects(alias.execute({ ...prepared, target: { network: aliasConfig.network.name, chainId: '0', endpoint: aliasConfig.bop.url } }, root, confirm, sign), (error) => error.code === 'ACCOUNT_PENDING');
  assert.equal((await readdir(root)).length, 1);
});

test('business plaintext and serialized transaction are absent from all persisted files', async (t) => {
  const root = await directory(t);
  const { workflow } = fixture();
  const operations = [
    { kind: 'contract-deploy', contractType: 'javascript', payload: 'function main() { return "PRIVATE_CONTRACT_CANARY"; }', initBalanceUnits: '0', initInput: 'PRIVATE_INIT_CANARY' },
    { kind: 'contract-call', destAddress: destination.encAddress, amountUnits: '0', input: 'PRIVATE_CALL_CANARY' },
    { kind: 'set-metadata', key: 'PRIVATE_KEY_CANARY', value: 'PRIVATE_VALUE_CANARY', version: '0', deleteFlag: false }
  ];
  const prepared = await workflow.prepare({ ...plan, operations }, key.encPublicKey);
  await workflow.execute(prepared, root, confirm, sign);
  const { dir, names } = await files(root);
  for (const name of names) {
    const content = await readFile(join(dir, name), 'utf8');
    for (const forbidden of ['PRIVATE_', prepared.blob, key.encPublicKey, 'transaction', 'operations']) assert.ok(!content.includes(forbidden));
  }
});

test('different prepared deployment or altered blob cannot execute', async (t) => {
  const root = await directory(t);
  const { workflow } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  await assert.rejects(workflow.execute({ ...prepared, target: { ...prepared.target, endpoint: 'https://other.invalid' } }, root, confirm, sign), (error) => error.code === 'PLAN');
  await assert.rejects(workflow.execute({ ...prepared, blob: `${prepared.blob}00` }, root, confirm, sign));
  assert.deepEqual(await readdir(root), []);
});

test('journal failure cannot submit a transaction', async (t) => {
  const root = await directory(t);
  const { workflow, calls } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  await workflow.execute(prepared, root, async () => false, sign);
  const { dir } = await files(root);
  await writeFile(join(dir, `${prepared.hash}.json`), 'broken');
  await assert.rejects(workflow.execute(prepared, root, confirm, sign), (error) => error.code === 'JOURNAL');
  assert.ok(calls.every((call) => call.name !== 'submitTransaction'));
});

test('receipt persistence failure returns known local hash and keeps account pointer', async (t) => {
  const root = await directory(t);
  const { workflow, state } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  state.onSubmit = async () => {
    const { dir } = await files(root);
    const path = join(dir, `${prepared.hash}.json`);
    await rm(path);
    await mkdir(path);
  };
  const result = await workflow.execute(prepared, root, confirm, sign);
  assert.equal(result.status, 'indeterminate');
  assert.equal(result.data.hash, prepared.hash);
  assert.match(result.warnings[0], /persistence failed/);
  const { dir } = await files(root);
  assert.equal(JSON.parse(await readFile(join(dir, 'current.json'), 'utf8')).hash, prepared.hash);
});

for (const [name, history, expected] of [
  ['not found', () => ({ error_code: 4 }), 'indeterminate'],
  ['empty list', () => ({ error_code: 0, result: { transactions: [] } }), 'indeterminate'],
  ['other hash', () => ({ error_code: 0, result: { transactions: [{ hash: 'a'.repeat(64), ledger_seq: 1, error_code: 0 }] } }), 'indeterminate'],
  ['not in a ledger', (p) => ({ error_code: 0, result: { transactions: [{ hash: p.hash, ledger_seq: 0, error_code: 0 }] } }), 'indeterminate'],
  ['timeout code', (p) => ({ error_code: 0, result: { transactions: [{ hash: p.hash, ledger_seq: 123, error_code: 5 }] } }), 'indeterminate'],
  ['unknown code', (p) => ({ error_code: 0, result: { transactions: [{ hash: p.hash, ledger_seq: 123, error_code: 999999 }] } }), 'indeterminate'],
  ['platform error code', (p) => ({ error_code: 0, result: { transactions: [{ hash: p.hash, ledger_seq: 123, error_code: 1200 }] } }), 'indeterminate'],
  ['on-chain success', (p) => ({ error_code: 0, result: { transactions: [{ hash: p.hash, blob: p.blob, ledger_seq: 123, error_code: 0 }] } }), 'ok'],
  ['on-chain execution failure', (p) => ({ error_code: 0, result: { transactions: [{ hash: p.hash, ledger_seq: 123, error_code: 151 }] } }), 'failed']
]) test(`history ${name} maps to ${expected}`, async (t) => {
  const root = await directory(t);
  const { workflow, state, calls } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  const execution = await workflow.execute(prepared, root, confirm, sign);
  state.history = history(prepared);
  const result = await workflow.status(execution.data.recordPath);
  assert.equal(result.status, expected);
  const record = JSON.parse(await readFile(execution.data.recordPath, 'utf8'));
  assert.equal(record.status, expected === 'indeterminate' ? 'pending' : expected);
  assert.equal(calls.at(-1).url.searchParams.get('hash'), prepared.hash);
  assert.equal(calls.at(-1).url.searchParams.get('domainid'), '0');
});

test('only a successful recorded JS deployment exposes the receipt address', async (t) => {
  for (const [deploy, code] of [[true, 0], [false, 0], [true, 152]]) {
    const { workflow, state } = fixture();
    const operations = deploy ? [{ kind: 'contract-deploy', contractType: 'javascript', payload: 'function main() {}', initBalanceUnits: '0', initInput: '' }] : plan.operations;
    const prepared = await workflow.prepare({ ...plan, operations }, key.encPublicKey);
    const execution = await workflow.execute(prepared, await directory(t), confirm, sign);
    const error_desc = JSON.stringify([{ contract_address: destination.encAddress, operation_index: 0, vm_type: 0 }]);
    state.history = { error_code: 0, result: { transactions: [{ hash: prepared.hash, ledger_seq: 123, error_code: code, actual_fee: 591, error_desc }] } };
    const result = await workflow.status(execution.data.recordPath);
    assert.equal(result.data.actualFeeUnits, '591');
    assert.equal(result.data.contractAddress, deploy && !code ? destination.encAddress : undefined);
  }
});

test('reconciled final result unblocks the next nonce but never the old blob', async (t) => {
  const root = await directory(t);
  const { workflow, state, calls } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  const execution = await workflow.execute(prepared, root, confirm, sign);
  state.history = { error_code: 0, result: { transactions: [{ hash: prepared.hash, ledger_seq: 123, error_code: 0 }] } };
  assert.equal((await workflow.status(execution.data.recordPath)).status, 'ok');
  await assert.rejects(workflow.execute(prepared, root, confirm, sign), (error) => error.code === 'REPLAY');
  state.account.result.nonce = 1;
  const next = await workflow.prepare({ ...plan, nonce: '2' }, key.encPublicKey);
  assert.equal((await workflow.execute(next, root, confirm, sign)).status, 'pending');
  assert.equal(calls.filter((call) => call.name === 'submitTransaction').length, 2);
});

test('mismatched or conflicting history is not persisted as final', async (t) => {
  const root = await directory(t);
  const { workflow, state } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  const execution = await workflow.execute(prepared, root, confirm, sign);
  for (const transactions of [
    [{ hash: prepared.hash, blob: '00', ledger_seq: 123, error_code: 0 }],
    [{ hash: prepared.hash, ledger_seq: 123, error_code: 0 }, { hash: prepared.hash, ledger_seq: 123, error_code: 151 }]
  ]) {
    state.history = { error_code: 0, result: { transactions } };
    await assert.rejects(workflow.status(execution.data.recordPath), (error) => error.code === 'HISTORY_QUERY');
    assert.equal(JSON.parse(await readFile(execution.data.recordPath, 'utf8')).status, 'pending');
  }
});

test('prepared object extensions cannot leak into confirmation or journal', async (t) => {
  const root = await directory(t);
  const { workflow } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  prepared.apiSecret = 'EXTRA_SECRET_CANARY';
  prepared.fee.apiSecret = 'EXTRA_SECRET_CANARY';
  const result = await workflow.execute(prepared, root, async (summary) => {
    assert.ok(!JSON.stringify(summary).includes('EXTRA_SECRET_CANARY'));
    return true;
  }, sign);
  assert.ok(!(await readFile(result.data.recordPath, 'utf8')).includes('EXTRA_SECRET_CANARY'));
});

test('final status cannot be changed by a conflicting later response', async (t) => {
  const root = await directory(t);
  const { workflow, state } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  const execution = await workflow.execute(prepared, root, confirm, sign);
  const tx = { hash: prepared.hash, ledger_seq: 123, error_code: 0 };
  state.history = { error_code: 0, result: { transactions: [tx] } };
  assert.equal((await workflow.status(execution.data.recordPath)).status, 'ok');
  tx.error_code = 151;
  await assert.rejects(workflow.status(execution.data.recordPath), (error) => error.code === 'HISTORY_QUERY');
  assert.equal(JSON.parse(await readFile(execution.data.recordPath, 'utf8')).status, 'ok');
});

test('status shares the account execution lock and never sends a transaction', async (t) => {
  const root = await directory(t);
  const { workflow, calls } = fixture();
  const prepared = await workflow.prepare(plan, key.encPublicKey);
  const execution = await workflow.execute(prepared, root, confirm, sign);
  const { dir } = await files(root);
  await writeFile(join(dir, 'execution.lock'), '{}');
  const previousCalls = calls.length;
  await assert.rejects(workflow.status(execution.data.recordPath), (error) => error.code === 'ACCOUNT_BUSY');
  assert.equal(calls.length, previousCalls);
});

test('all supported transaction intents pass through the same guarded execution', async (t) => {
  const operations = [
    { kind: 'account-activate', destAddress: destination.encAddress, initBalanceUnits: '0' },
    { kind: 'contract-deploy', contractType: 'javascript', payload: 'function main() {}', initBalanceUnits: '0', initInput: '' },
    { kind: 'contract-deploy', contractType: 'evm', payload: '00', initBalanceUnits: '0', initInput: '' },
    { kind: 'contract-call', destAddress: destination.encAddress, amountUnits: '0', input: '{}' },
    { kind: 'set-metadata', key: 'x', value: 'y', version: '0', deleteFlag: false }
  ];
  for (const op of operations) {
    const root = await directory(t);
    const { workflow, calls } = fixture();
    const prepared = await workflow.prepare({ ...plan, operations: [op] }, key.encPublicKey);
    const execution = await workflow.execute(prepared, root, confirm, sign);
    assert.equal(execution.status, 'pending');
    assert.equal(JSON.parse(await readFile(execution.data.recordPath, 'utf8')).hash, prepared.hash);
    assert.equal(calls.find((call) => call.name === 'submitTransaction').body.items[0].transaction_blob, prepared.blob);
    assert.equal(calls.filter((call) => call.name === 'submitTransaction').length, 1);
  }
});
