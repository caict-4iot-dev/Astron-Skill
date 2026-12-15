import test from 'node:test';
import assert from 'node:assert/strict';
import { units, displayUnits, uint, json, failure, ToolError } from '../dist/core.js';
import { configSchema } from '../dist/config.js';
import { Http, endpoint } from '../dist/http.js';
import { Bop } from '../dist/bop.js';

const config = configSchema.parse({ network: { family: 'astron-international', name: 'mock-international', expectedChainId: '9876543210123456789' }, bop: { url: 'https://mock.invalid/gateway' } });
function mock(body, calls = []) {
  return new Http(async (url, options) => { calls.push({ url: String(url), ...options }); return new Response(typeof body === 'string' ? body : JSON.stringify(body), { headers: { 'content-type': 'application/json' } }); });
}

test('amount conversion preserves units far beyond Number safe range', () => {
  assert.equal(units('9007199254740993.12345678'), 900719925474099312345678n);
  assert.equal(displayUnits('900719925474099312345678'), '9007199254740993.12345678');
  assert.equal(units('0.00000001'), 1n);
  assert.equal(displayUnits(100000000n), '1');
  assert.equal(displayUnits(0n), '0');
});

for (const value of ['1e8', '-1', '01', '1.000000001', ' 1', '.1', 'NaN']) test(`reject amount ${value}`, () => assert.throws(() => units(value)));
test('unsafe Number cannot be recovered by pretending it is an integer string', () => assert.throws(() => uint(9007199254740992)));
test('JSON integers stay lossless and reject prototype keys', () => {
  assert.equal(json.parse('{"balance":900719925474099312345678}').balance, 900719925474099312345678n);
  assert.throws(() => json.parse('{"__proto__":{}}'));
});
test('raw exceptions are not emitted', () => assert.ok(!JSON.stringify(failure(new Error('PRIVATE_CANARY'))).includes('PRIVATE_CANARY')));
test('config has no fallback node, secret fields or direct chain URL', () => {
  assert.equal(configSchema.safeParse({}).success, false);
  for (const addition of [{ privateKey: 'canary' }, { directNodeUrl: 'https://mock.invalid' }]) assert.equal(configSchema.safeParse({ ...config, ...addition }).success, false);
  for (const url of ['http://mock.invalid', 'https://name:password@mock.invalid', 'https://mock.invalid?apiKey=canary', 'https://mock.invalid#secret']) assert.equal(configSchema.safeParse({ ...config, bop: { url } }).success, false);
  assert.equal(configSchema.safeParse({ ...config, network: { ...config.network, family: 'domestic' } }).success, false);
});
test('paths preserve an approved gateway prefix', () => assert.equal(endpoint('https://mock.invalid/gateway', 'base/key/hello').href, 'https://mock.invalid/gateway/base/key/hello'));
test('paths cannot escape to another host', () => {
  for (const path of ['/bad', '../bad', 'https://evil.invalid']) assert.throws(() => endpoint(config.bop.url, path));
});
test('read timeout is not zero balance; remote error text stays private', async () => {
  const calls = [];
  const http = new Http(async (_url, options) => { calls.push(options); throw new Error('TOKEN_CANARY'); });
  await assert.rejects(http.data(new URL('https://mock.invalid'), 'GET'), (error) => error.status === 'failed' && !error.message.includes('CANARY'));
  assert.equal(calls.length, 1);
  assert.equal(calls[0].redirect, 'error');
});
test('write network failure is indeterminate and never replayed', async () => {
  let count = 0;
  const http = new Http(async () => { count++; throw new Error('lost'); });
  await assert.rejects(http.data(new URL('https://mock.invalid'), 'POST', {}, {}, true), (error) => error.status === 'indeterminate');
  assert.equal(count, 1);
});
test('timeout remains active while body stalls', async () => {
  const http = new Http(async (_url, options) => new Response(new ReadableStream({ start(controller) { options.signal.addEventListener('abort', () => controller.error(new Error('aborted'))); } })), 20);
  await assert.rejects(http.data(new URL('https://mock.invalid'), 'GET'), /Read failed/);
});
test('write invalid JSON or HTTP error is not reported as known failure or success', async () => {
  await assert.rejects(mock('not JSON').data(new URL('https://mock.invalid'), 'POST', {}, {}, true), (error) => error.status === 'indeterminate');
  await assert.rejects(new Http(async () => new Response('', { status: 500 })).data(new URL('https://mock.invalid'), 'POST', {}, {}, true), (error) => error.status === 'indeterminate');
});
test('permit query uses POST requestNo and secret header', async () => {
  const calls = [];
  const bop = new Bop(config, { apiKey: 'synthetic-key', apiSecret: 'synthetic-secret' }, mock({}, calls));
  await bop.read('permitStatus', { requestNo: 'request-1' });
  assert.equal(calls[0].method, 'POST');
  assert.equal(calls[0].url, 'https://mock.invalid/gateway/permit/synthetic-key/data/query/status');
  assert.equal(calls[0].headers['api-secret'], 'synthetic-secret');
  assert.deepEqual(JSON.parse(calls[0].body), { requestNo: 'request-1' });
  await assert.rejects(bop.read('permitStatus', { address: 'not-requestNo' }));
});
test('BOP snapshots target network and credentials before external mutation', async () => {
  const supplied = structuredClone(config);
  const credentials = { apiKey: 'synthetic-key', apiSecret: 'synthetic-secret' };
  const calls = [];
  const bop = new Bop(supplied, credentials, mock('{"network_id":9876543210123456789}', calls));
  supplied.bop.url = 'https://other.invalid/changed';
  supplied.network.expectedChainId = '988';
  credentials.apiKey = 'changed-key';
  credentials.apiSecret = 'changed-secret';
  await bop.checkNetwork();
  assert.deepEqual(bop.target(), { network: config.network.name, chainId: '0', endpoint: config.bop.url });
  assert.equal(calls[0].url, 'https://mock.invalid/gateway/base/synthetic-key/hello');
  assert.equal(calls[0].headers['api-secret'], 'synthetic-secret');
});
test('BOP validates international configuration before sending credentials', () => {
  const credentials = { apiKey: 'synthetic-key' };
  for (const changed of [
    { ...config, network: { ...config.network, family: 'domestic' } },
    { ...config, bop: { url: 'http://mock.invalid' } },
    { ...config, bop: { url: 'https://mock.invalid?token=secret' } }
  ]) assert.throws(() => new Bop(changed, credentials), { code: 'CONFIG' });
});
test('enhance contract address uses hash, never tx_id', async () => {
  const calls = [];
  const bop = new Bop(config, { apiKey: 'synthetic-key' }, mock({}, calls));
  await bop.read('contractAddress', { hash: 'synthetic-hash' });
  assert.ok(calls[0].url.endsWith('/tx/query/contractAddress?hash=synthetic-hash'));
  await assert.rejects(bop.read('contractAddress', { tx_id: 'wrong' }));
});
test('network checks actual hello.network_id as a lossless integer', async () => {
  await new Bop(config, { apiKey: 'synthetic-key' }, mock('{"network_id":9876543210123456789}')).checkNetwork();
  await assert.rejects(new Bop(config, { apiKey: 'synthetic-key' }, mock({ chain_id: config.network.expectedChainId })).checkNetwork(), (error) => error.code === 'NETWORK_MISMATCH');
  await assert.rejects(new Bop(config, { apiKey: 'synthetic-key' }, mock({ network_id: [config.network.expectedChainId] })).checkNetwork(), { code: 'INTEGER' });
});
test('account zero gives personal application guidance, large balance stays exact', async () => {
  const zero = await new Bop(config, { apiKey: 'synthetic-key' }, mock({ error_code: 0, result: { balance: 0 } })).account('synthetic-address');
  assert.equal(zero.hasXinghuo, false);
  assert.match(zero.action, /personally/);
  const large = await new Bop(config, { apiKey: 'synthetic-key' }, mock('{"error_code":0,"result":{"balance":900719925474099312345678}}')).account('synthetic-address');
  assert.equal(large.balance, '9007199254740993.12345678');
});
test('omitted balance defaults to zero only for a successful matching account', async () => {
  const address = 'synthetic-address';
  const read = body => new Bop(config, { apiKey: 'synthetic-key' }, mock(body)).account(address);
  const result = await read({ success: true, error_code: 0, result: { address } });
  assert.equal(result.balanceUnits, '0');
  assert.equal(result.nextNonce, '1');
  assert.equal(result.account.balance, undefined);
  assert.match(result.action, /personally/);
  await assert.rejects(read({ success: false, error_code: 0, result: { address } }));
  for (const balance of [null, '', -1]) await assert.rejects(read({ error_code: 0, result: { address, balance } }));
});
test('failed or unidentified missing account is not zero', async () => {
  for (const body of [{ error_code: 4 }, { error_code: 0, result: {} }, { result: { balance: 0 } }]) {
    await assert.rejects(new Bop(config, { apiKey: 'synthetic-key' }, mock(body)).account('synthetic-address'));
  }
});
for (const [label, result, domainId] of [
  ['another address', { address: 'another-address', balance: 0 }, undefined],
  ['invalid address', { address: null, balance: 0 }, undefined],
  ['another domain', { address: 'synthetic-address', domainid: 2, balance: 0 }, '1'],
  ['invalid domain', { domainid: null, balance: 0 }, '1']
]) test(`account rejects ${label} rather than reporting zero balance`, async () => {
  const calls = [];
  const bop = new Bop(config, { apiKey: 'synthetic-key' }, mock({ error_code: 0, result }, calls));
  await assert.rejects(bop.account('synthetic-address', domainId), { code: 'ACCOUNT_QUERY' });
  assert.equal(calls.length, 1);
});
test('account accepts matching identity and domain without changing exact balance', async () => {
  const calls = [];
  const result = { address: 'synthetic-address', domainid: 1, balance: '900719925474099312345678' };
  const account = await new Bop(config, { apiKey: 'synthetic-key' }, mock({ error_code: 0, result }, calls)).account('synthetic-address', '1');
  assert.equal(account.balance, '9007199254740993.12345678');
  assert.equal(account.hasXinghuo, true);
  assert.equal(account.action, undefined);
  assert.equal(new URL(calls[0].url).searchParams.get('domainid'), '1');
});
test('only allowlisted queries can be reached', async () => {
  const bop = new Bop(config, { apiKey: 'synthetic-key' }, mock({}));
  await assert.rejects(bop.read('submitTransaction'));
  await assert.rejects(bop.read('getAccount', { address: 'a', privateKey: 'b' }));
  await assert.rejects(bop.read('query', { page: 1, page_size: 10, bid: 'a' }));
  await assert.rejects(bop.read('getTransactionCache', {}));
});
test('callContract is always opt_type=2', async () => {
  const calls = [];
  const bop = new Bop(config, { apiKey: 'synthetic-key' }, mock({}, calls));
  await bop.callContract({ contract_address: 'synthetic-address', input: '{}' });
  assert.equal(JSON.parse(calls[0].body).opt_type, 2);
  await assert.rejects(bop.callContract({ contract_address: 'a', input: '{}', opt_type: 1 }));
});
