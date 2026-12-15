import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import encryption from '@caict-bif/bif-encryption';
import { main } from '../dist/cli.js';
import { failure } from '../dist/core.js';

const config = { network: { family: 'astron-international', name: 'mock-international', expectedChainId: '987' }, bop: { url: 'https://mock.invalid/gateway' } };
async function fixture(t, value, deployment = config) {
  const dir = await mkdtemp(join(tmpdir(), 'astron-agent-read-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const input = join(dir, 'input.json');
  const configuration = join(dir, 'config.json');
  await writeFile(input, JSON.stringify(value));
  await writeFile(configuration, JSON.stringify(deployment));
  return ['--input', input, '--config', configuration];
}

test('contract-receipt checks deployment and linked event evidence through read-only CLI', async (t) => {
  const hash = 'a'.repeat(64), childHash = 'b'.repeat(64);
  const contractAddress = encryption.getBidAndKeyPair().encAddress;
  const evmAddress = 'ab'.repeat(24);
  const credentials = { apiKey: 'synthetic-key' };
  const deployment = { network: { family: config.network.family, name: 'mock' }, bop: config.bop };
  const args = await fixture(t, { credentials, params: { hash } }, deployment);
  const run = input => main(['bop', 'contract-receipt', '--allow-agent-secrets', ...input]);
  await assert.rejects(main(['bop', 'contract-receipt', ...args]), { code: 'AGENT_SECRET_CONSENT' });
  const parent = { hash, ledger_seq: 12, error_code: 0, transaction: { operations: [{ type: 1, create_account: { contract: { type: 1 } } }] },
    error_desc: JSON.stringify([{ contract_address: contractAddress, contract_evm_address: evmAddress, operation_index: 0, vm_type: 1 }]) };
  const topic = '938d2ee5be9cfb0f7270ee2eff90507e94b37625d9d2b3a61c97d30a4560b829';
  const log = { topic, topics: [topic], datas: ['2a'.padStart(64, '0')] };
  const child = { hash: childHash, ledger_seq: 12, error_code: 0, transaction: { source_address: contractAddress, operations: [{ type: 8, log }] } };
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    assert.equal(init.method, 'GET');
    assert.ok(url.pathname.endsWith('/getTransactionHistory'));
    const row = url.searchParams.get('hash') === hash ? parent : child;
    return Response.json({ error_code: 0, result: { transactions: [row] } });
  });
  assert.deepEqual((await run(args)).data, { hash, ledgerSeq: '12', contractAddress, evmAddress });
  parent.error_code = 151;
  assert.equal((await run(args)).status, 'failed');
  parent.error_code = 0;
  parent.transaction.operations = [{ type: 7, pay_coin: { dest_address: contractAddress, input: '6000' } }];
  parent.contract_tx_hashes = [childHash];
  const event = { name: 'Changed', types: ['uint256'], indexed: [false] };
  const query = await fixture(t, { credentials, params: { hash, contractAddress, event } }, deployment);
  assert.deepEqual((await run(query)).data, { hash, ledgerSeq: '12', contractAddress, childHash, signature: 'Changed(uint256)', values: ['42'] });
  for (const [obj, key, invalid] of [[child, 'ledger_seq', 13], [child, 'error_code', 151], [child, 'hash', hash], [child.transaction, 'source_address', 'other'], [log, 'topic', hash], [parent, 'contract_tx_hashes', [childHash, childHash]]]) {
    const original = obj[key];
    obj[key] = invalid;
    assert.equal((await run(query)).status, 'failed');
    obj[key] = original;
  }
});

test('BOP CLI credentials require explicit consent and cannot enable unrelated secret commands', async (t) => {
  const args = await fixture(t, { credentials: { apiKey: 'synthetic-key' }, route: 'hello' });
  await assert.rejects(main(['bop', 'read', ...args]), { code: 'AGENT_SECRET_CONSENT' });
  await assert.rejects(main(['bop', 'submitTransaction', '--allow-agent-secrets', ...args]), { code: 'SECRET_SCOPE' });
  await assert.rejects(main(['offline', 'amount', '--allow-agent-secrets', ...args]), { code: 'SECRET_SCOPE' });
});

test('status keeps DID unavailable and directs unsupported writes to approved execute', async () => {
  const status = await main(['did', 'status']);
  assert.equal(status.data.remoteCliEnabled, false);
  assert.ok(status.data.blockers.some((item) => item.includes('human authorization')));
  assert.ok(!status.data.blockers.includes('Trusted terminal'));
  for (const group of ['bop', 'evidence']) {
    await assert.rejects(main([group, 'submit']), (error) => {
      assert.equal(error.status, 'needs_input');
      assert.equal(error.code, 'TRUSTED_SESSION_REQUIRED');
      assert.match(error.message, /not exposed/);
      assert.match(error.message, /execute/);
      assert.match(error.message, /per-operation/);
      return true;
    });
  }
});

test('BOP reads use only the chosen URL and need no network ID or preliminary hello', async (t) => {
  const credentials = { apiKey: 'synthetic-key' };
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url) => {
    calls.push(url.href);
    return Response.json({ error_code: 0, result: { balance: '1' } });
  });
  for (const [command, fields, path] of [
    ['account', { address: 'synthetic-address' }, 'getAccount?address=synthetic-address'],
    ['read', { route: 'getLedger' }, 'getLedger'],
    ['read', { route: 'hello' }, 'hello'],
    ['contract-call', { params: { contract_address: 'contract', input: '{}' } }, 'callContract']
  ]) {
    const deployment = { network: { family: config.network.family, name: 'mock' }, bop: config.bop };
    const args = await fixture(t, { credentials, ...fields }, deployment);
    assert.equal((await main(['bop', command, '--allow-agent-secrets', ...args])).status, 'ok');
    assert.deepEqual(calls.splice(0), [`${config.bop.url}/base/synthetic-key/${path}`]);
  }
});

test('BOP basic read checks use bounded GETs and preserve business codes and omitted results', async (t) => {
  const deployment = { network: { family: config.network.family, name: 'mock' }, bop: config.bop };
  const credentials = { apiKey: 'synthetic-key' };
  const seq = '9007199254740993';
  const hash = 'ab'.repeat(32);
  const account = { address: 'synthetic-address' };
  const page = { page: 1, page_size: 1 };
  const ok = { success: true, error_code: 0 };
  const missing = { success: false, error_code: 4 };
  const entry = { hash, ledger_seq: seq };
  const history = { ...ok, result: { total_count: 1, transactions: [{ ...entry, error_code: 0 }] } };
  const cases = [
    ['getAccountBase', account, { ...ok, result: { ...account, priv: { master_weight: 1, thresholds: { tx_threshold: 1 } } } }],
    ['getAccountMetaData', account, ok],
    ['getLedger', { seq }, { ...ok, result: { header: { seq } } }],
    ['getTransactionHistory', { ledger_seq: '9007199254740994', start: 0, limit: 1 }, missing],
    ['query', page, { ...ok, result: { count: 1, total_page: 1, transaction_bases: [entry] } }],
    ['getTransactionHistory', { hash, domainid: '0' }, history],
    ['getTransactionHistory', { ledger_seq: seq, start: 0, limit: 1 }, history],
    ['getTransactionCache', { pool_type: 0, limit: 1 }, missing],
    ['getTransactionCache', { pool_type: 1, limit: 1 }, missing],
    ['getTxCacheSize', {}, { queue_size: 0 }], ['discarded', page, ok]
  ];
  const calls = [];
  const fetch = t.mock.method(globalThis, 'fetch', async (url, options) => {
    const [, , response] = cases[calls.length];
    calls.push({ url, options });
    return Response.json(response);
  });
  for (const [index, [route, params, response]] of cases.entries()) {
    const args = await fixture(t, { credentials, route, params }, deployment);
    const result = await main(['bop', 'read', '--allow-agent-secrets', ...args]);
    assert.equal(result.status, 'ok');
    assert.equal(calls.length, index + 1);
    const { url, options } = calls[index];
    assert.equal(url.origin, 'https://mock.invalid');
    assert.equal(url.pathname, `/gateway/base/synthetic-key/${route === 'discarded' ? 'query/discard' : route}`);
    assert.equal(url.searchParams.toString(), new URLSearchParams(params).toString());
    assert.equal(options.method, 'GET');
    assert.equal(options.redirect, 'error');
    assert.equal(options.body, undefined);
    assert.ok(!('api-secret' in options.headers));
    assert.deepEqual(result.data, JSON.parse(JSON.stringify(response), (_, v) => typeof v === 'number' ? BigInt(v) : v));
  }
  assert.equal(fetch.mock.callCount(), cases.length);
});

test('BOP lists mask transaction project keys but leave custom metadata keys alone', async (t) => {
  const deployment = { network: { family: config.network.family, name: 'mock' }, bop: config.bop };
  const credentials = { apiKey: 'synthetic-key' };
  const entries = [{ api_key: 'other-project', status: 'test' }, { api_key: credentials.apiKey }, { hash: 'ab'.repeat(32) }];
  const metadata = { api_key: 'custom value', transaction_bases: entries.slice(0, 1) };
  t.mock.method(globalThis, 'fetch', async (url) => Response.json({
    result: url.pathname.endsWith('/getAccountMetaData') ? metadata : { transaction_bases: entries }
  }));
  for (const route of ['query', 'discarded', 'getAccountMetaData']) {
    const params = route === 'getAccountMetaData' ? { address: 'synthetic-address' } : { page: 1, page_size: 3 };
    const args = await fixture(t, { credentials, route, params }, deployment);
    const { data } = await main(['bop', 'read', '--allow-agent-secrets', ...args]);
    if (route === 'getAccountMetaData') assert.deepEqual(data.result, metadata);
    else assert.deepEqual(data.result.transaction_bases, [{ api_key: '[REDACTED]', status: 'test' }, { api_key: '[REDACTED]' }, entries[2]]);
  }
});

test('legacy network pin checks the original hello response exactly once', async (t) => {
  const args = await fixture(t, { credentials: { apiKey: 'synthetic-key' }, route: 'hello' });
  const response = { error_code: 0, result: { network_id: '987' } };
  const fetch = t.mock.method(globalThis, 'fetch', async () => Response.json(response));
  const result = await main(['bop', 'read', '--allow-agent-secrets', ...args]);
  assert.deepEqual(result.data, { ...response, error_code: 0n });
  assert.equal(fetch.mock.callCount(), 1);
  response.result.network_id = '988';
  assert.equal((await main(['bop', 'read', '--allow-agent-secrets', ...args])).error.code, 'NETWORK_MISMATCH');
  assert.equal(fetch.mock.callCount(), 2);
});

test('BOP agent read checks network, preserves exact balance and redacts echoed credentials', async (t) => {
  const args = await fixture(t, { credentials: { apiKey: 'synthetic-key', apiSecret: 'SYNTHETIC_SECRET' }, address: 'synthetic-address' });
  const original = globalThis.fetch;
  t.after(() => { globalThis.fetch = original; });
  const calls = [];
  globalThis.fetch = async (url, options) => {
    calls.push({ url: String(url), ...options });
    return Response.json(String(url).endsWith('/hello')
      ? { error_code: 0, result: { network_id: '987' } }
      : { error_code: 0, result: { balance: '9007199254740993123', echo: 'synthetic-key/SYNTHETIC_SECRET' } });
  };
  const result = await main(['bop', 'account', '--allow-agent-secrets', ...args]);
  assert.equal(result.status, 'ok');
  assert.equal(result.data.balanceUnits, '9007199254740993123');
  assert.equal(result.data.nextNonce, '1');
  assert.equal(result.data.account.nonce, undefined);
  assert.equal(result.data.account.echo, '[REDACTED]/[REDACTED]');
  assert.equal(calls.length, 2);
  assert.ok(calls.every((call) => call.method === 'GET' && call.headers['api-secret'] === 'SYNTHETIC_SECRET'));
  assert.ok(!JSON.stringify(result).includes('synthetic-key'));
});

for (const scenario of ['wrong-network', 'http-401', 'transport-secret']) test(`BOP read ${scenario} stops without retry or credential echo`, async (t) => {
  const args = await fixture(t, { credentials: { apiKey: 'synthetic-key' }, route: 'getLedger' });
  const original = globalThis.fetch;
  t.after(() => { globalThis.fetch = original; });
  let calls = 0;
  globalThis.fetch = async () => {
    calls++;
    if (scenario === 'transport-secret') throw new Error('synthetic-key');
    return scenario === 'http-401' ? new Response('', { status: 401 }) : Response.json({ result: { network_id: '988' } });
  };
  const result = await main(['bop', 'read', '--allow-agent-secrets', ...args]);
  assert.equal(result.status, 'failed');
  assert.equal(calls, 1);
  assert.ok(!JSON.stringify(result).includes('synthetic-key'));
});

for (const value of [
  { credentials: { apiKey: 'synthetic-key', password: 'synthetic-password' }, route: 'hello' },
  { credentials: { apiKey: 'synthetic-key' }, route: 'submitTransaction' },
  { credentials: { apiKey: 'synthetic-key' }, route: 'toString' },
  { credentials: { apiKey: 'synthetic-key' }, route: 'hello', params: { token: 'synthetic-token' } }
]) test('invalid agent read input is rejected before network', async (t) => {
  const args = await fixture(t, value);
  const original = globalThis.fetch;
  t.after(() => { globalThis.fetch = original; });
  globalThis.fetch = async () => { assert.fail('must not request'); };
  assert.equal((await main(['bop', 'read', '--allow-agent-secrets', ...args])).status, 'failed');
});

test('BOP contract-call forces read-only opt_type after network check', async (t) => {
  const args = await fixture(t, { credentials: { apiKey: 'synthetic-key' }, params: { contract_address: 'synthetic-contract', input: '{}' } });
  const original = globalThis.fetch;
  t.after(() => { globalThis.fetch = original; });
  const calls = [];
  globalThis.fetch = async (url, options) => {
    calls.push({ url: String(url), ...options });
    return Response.json(String(url).endsWith('/hello') ? { result: { network_id: '987' } } : { result: { value: 'synthetic-result' } });
  };
  assert.equal((await main(['bop', 'contract-call', '--allow-agent-secrets', ...args])).status, 'ok');
  assert.equal(calls.length, 2);
  assert.equal(JSON.parse(calls[1].body).opt_type, 2);
  assert.ok(calls[1].url.endsWith('/callContract'));
});

const address = encryption.getBidAndKeyPair().encAddress;
const probe = { family: 'astron-international', environment: 'testnet', url: config.bop.url, address, credentials: { apiKey: 'synthetic-key' } };
const hello = { network_id: '987', hash_type: 0 };
const ledger = { error_code: 0, result: { header: { seq: '9007199254740993' } } };

async function runProbe(t, value, responses, extra = []) {
  const args = await fixture(t, value);
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    const body = responses[calls.length];
    calls.push({ url, ...options });
    return body instanceof Response ? body : Response.json(body);
  });
  const result = await main(['bop', 'probe', '--allow-agent-secrets', ...args.slice(0, 2), ...extra]).catch(failure);
  assert.doesNotMatch(JSON.stringify(result), /synthetic-key|SECRET_CANARY|remote-text/u);
  return { result, calls };
}

test('BOP probe observes the declared testnet with three fixed GETs, no trusted config or secret header', async (t) => {
  const account = { address, balance: '9007199254740993123', nonce: '9007199254740994', auth_transfer: false, echo: 'synthetic-key/remote-text' };
  const { result, calls } = await runProbe(t, probe, [{ error_code: 0, result: hello }, ledger, { error_code: 0, result: account }]);
  assert.equal(result.status, 'ok');
  assert.equal(result.data.networkVerified, false);
  assert.equal(result.data.observedNetworkId, '987');
  assert.equal(result.data.hashType, '0');
  assert.equal(result.data.ledgerSeq, '9007199254740993');
  assert.equal(result.data.account.balanceUnits, account.balance);
  assert.equal(result.data.account.balance, '90071992547.40993123');
  assert.equal(result.data.account.nonce, account.nonce);
  assert.equal(result.data.account.nextNonce, '9007199254740995');
  assert.equal(result.data.account.authTransfer, false);
  assert.equal(result.data.account.action, undefined);
  assert.deepEqual(calls.map(({ url }) => url.pathname), ['hello', 'getLedger', 'getAccount'].map((name) => `/gateway/base/synthetic-key/${name}`));
  assert.ok(calls.every((c) => c.url.origin === 'https://mock.invalid' && c.method === 'GET' && !c.body && c.redirect === 'error' && !('api-secret' in c.headers)));
  assert.equal(calls[2].url.searchParams.get('address'), address);
});

test('BOP probe honors optional secret header and reports first nonce separately from confirmed zero balance', async (t) => {
  const value = { ...probe, credentials: { ...probe.credentials, apiSecret: 'SECRET_CANARY' } };
  const { result, calls } = await runProbe(t, value, [hello, ledger, { error_code: 0, result: { address, balance: 0, token: 'remote-text' } }]);
  assert.equal(result.status, 'ok');
  assert.equal(result.data.account.balance, '0');
  assert.match(result.data.account.action, /personally/u);
  assert.equal(result.data.account.authTransfer, undefined);
  assert.equal(result.data.account.nonce, undefined);
  assert.equal(result.data.account.nextNonce, '1');
  assert.ok(calls.every((c) => c.headers['api-secret'] === 'SECRET_CANARY'));
});

test('probe continues without network_id and never substitutes chain_id', async (t) => {
  const { result, calls } = await runProbe(t, probe, [{ chain_id: 0 }, ledger, { error_code: 0, result: { address, balance: 1 } }]);
  assert.equal(result.status, 'ok');
  assert.equal(result.data.observedNetworkId, undefined);
  assert.equal(calls.length, 3);
});

for (const [name, responses, stage, message] of [
  ['missing Secret', [{ error_code: 1207, error_desc: 'remote-text', ...hello }], 'hello', /1207/u],
  ['HTTP denial', [new Response('remote-text', { status: 401 })], 'hello', /401/u],
  ['unusable network_id', [{ network_id: ['987'] }], 'hello'],
  ['failed ledger', [hello, { ...ledger, error_code: 1202 }], 'getLedger', /1202/u],
  ['missing height', [hello, { error_code: 0, result: { header: {} } }], 'getLedger'],
  ['nonexistent account', [hello, ledger, { error_code: 103, result: { balance: 0 } }], 'getAccount', /103/u],
  ['missing balance and address', [hello, ledger, { error_code: 0, result: {} }], 'getAccount'],
  ['null nonce', [hello, ledger, { error_code: 0, result: { address, balance: 1, nonce: null } }], 'getAccount'],
  ['wrong BID', [hello, ledger, { error_code: 0, result: { address: 'another', balance: 0 } }], 'getAccount']
]) test(`BOP probe stops at ${name} without retry or inferring zero`, async (t) => {
  const { result, calls } = await runProbe(t, probe, responses);
  assert.equal(result.status, 'failed');
  assert.equal(result.data.failedAt, stage);
  if (message) assert.match(result.error.message, message);
  if (stage === 'getAccount') assert.equal(result.data.ledgerSeq, ledger.result.header.seq);
  assert.equal(result.data.account, undefined);
  assert.equal(calls.length, responses.length);
});

test('probe requires consent; ordinary BOP commands still require a confirmed deployment', async () => {
  await assert.rejects(main(['bop', 'probe']), { code: 'AGENT_SECRET_CONSENT' });
  for (const command of ['read', 'account', 'prepare', 'execute']) {
    await assert.rejects(main(['bop', command, '--allow-agent-secrets']), { code: 'CONFIG_REQUIRED' });
  }
});

for (const change of [
  { credentials: {} }, { credentials: { apiKey: 'bad/path' } }, { credentials: { ...probe.credentials, privateKey: 'SECRET_CANARY' } },
  { family: 'other' }, { environment: 'mainnet' }, { address: 'bad' }, { url: 'http://mock.invalid' },
  { url: 'https://mock.invalid?key=SECRET_CANARY' }, { route: 'submitTransaction' }, { expectedChainId: '987' }
]) test(`BOP probe rejects unsupported ${Object.keys(change)[0]} before requesting`, async (t) => {
  const { result, calls } = await runProbe(t, { ...probe, ...change }, []);
  assert.equal(result.status, 'failed');
  assert.equal(calls.length, 0);
});

for (const option of ['--config', '--identity', '--node', '--output']) test(`BOP probe never silently ignores ${option}`, async (t) => {
  const { result, calls } = await runProbe(t, probe, [], [option, 'unexpected']);
  assert.equal(result.status, 'failed');
  assert.equal(calls.length, 0);
});
