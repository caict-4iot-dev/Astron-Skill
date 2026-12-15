import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import encryption from '@caict-bif/bif-encryption';
import { BopSubscriptions, subscriptionRequests } from '../dist/subscriptions.js';
import { configSchema } from '../dist/config.js';

const config = configSchema.parse({ network: { family: 'astron-international', name: 'synthetic', expectedChainId: '987' }, bop: { url: 'https://mock.invalid/gateway', subscriptionUrl: 'wss://mock.invalid/approved/subscribe' } });
const address = encryption.privateKeyManagerByKey(encryption.getEncPrivateKeyByRaw(Array(32).fill(21), encryption.CRYPTO_ED25519)).encAddress;
class Socket extends EventTarget {
  sent = [];
  closed = 0;
  send(data) { this.sent.push(JSON.parse(data)); }
  close() { this.closed++; }
  open() { this.dispatchEvent(new Event('open')); }
  frame(value) { this.dispatchEvent(new MessageEvent('message', { data: typeof value === 'string' ? value : JSON.stringify(value) })); }
}
function fixture(requests = [{ type: 1 }], receive = () => {}) {
  const socket = new Socket();
  const controller = new AbortController();
  const connections = [];
  const service = new BopSubscriptions(config, (url) => { connections.push(url); return socket; });
  const result = service.watch(requests, receive, controller.signal);
  return { socket, controller, connections, result };
}

test('four documented request types use exact wire shape', async () => {
  const requests = [{ type: 1 }, ...[2, 3, 4].map((type) => ({ type, message: [address] }))];
  const f = fixture(requests);
  f.socket.open();
  assert.deepEqual(f.socket.sent, [...requests, { type: 0, message: 'ping' }]);
  assert.deepEqual(f.connections, ['wss://mock.invalid/approved/subscribe']);
  f.controller.abort();
  assert.equal((await f.result).status, 'cancelled');
});

for (const value of [[], [{ type: 0 }], [{ type: -1 }], [{ type: 5 }], [{ type: 1, message: [] }], [{ type: 1 }, { type: 1 }], [{ type: 2 }], [{ type: 2, message: [] }], [{ type: 2, message: Array(101).fill(address) }], [{ type: 3, message: ['not-a-bid'] }], [{ type: 4, message: [address], arbitrary: true }]]) test(`invalid subscription request is rejected: ${JSON.stringify(value).slice(0, 100)}`, () => {
  assert.throws(() => subscriptionRequests(value));
});

test('100 addresses are permitted, but an invalid request never starts a connection', async () => {
  assert.equal(subscriptionRequests([{ type: 2, message: Array(100).fill(address) }])[0].message.length, 100);
  let connected = false;
  const service = new BopSubscriptions(config, () => { connected = true; return new Socket(); });
  await assert.rejects(service.watch([{ type: 2, message: ['bad'] }], () => {}, new AbortController().signal));
  assert.equal(connected, false);
});

test('oversized sparse subscription collection is rejected within bounded process resources', () => {
  const child = spawnSync(process.execPath, ['--max-old-space-size=64', '--input-type=module', '-e', `
    import assert from 'node:assert/strict';
    import { subscriptionRequests } from './dist/subscriptions.js';
    assert.throws(() => subscriptionRequests(new Array(100000000)));
  `], { cwd: process.cwd(), encoding: 'utf8', timeout: 5000 });
  assert.equal(child.status, 0, child.stderr || String(child.error));
});

test('missing, insecure or credential-bearing URL is rejected without guessing a target', () => {
  for (const url of [undefined, 'ws://mock.invalid', 'wss://name:password@mock.invalid', 'wss://mock.invalid?token=secret', 'wss://mock.invalid#secret']) {
    assert.throws(() => new BopSubscriptions({ ...config, bop: { url: config.bop.url, subscriptionUrl: url } }));
  }
});

test('cancellation before connection does not create a socket', async () => {
  const controller = new AbortController(); controller.abort();
  const service = new BopSubscriptions(config, () => { throw new Error('must not connect'); });
  assert.deepEqual(await service.watch([{ type: 1 }], () => {}, controller.signal), { status: 'cancelled', data: { events: 0 } });
});

test('caller mutation cannot replace the configured subscription target or chain check', async () => {
  const supplied = structuredClone(config);
  const socket = new Socket();
  const connections = [];
  const service = new BopSubscriptions(supplied, (url) => { connections.push(url); return socket; });
  supplied.bop.subscriptionUrl = 'wss://other.invalid/changed';
  supplied.network.expectedChainId = '988';
  const controller = new AbortController();
  const seen = [];
  const result = service.watch([{ type: 1 }], (event) => seen.push(event), controller.signal);
  socket.open();
  socket.frame({ type: 1, message: { chain_id: 0 } });
  assert.equal(seen.length, 1);
  assert.deepEqual(connections, [config.bop.subscriptionUrl]);
  socket.frame({ type: 1, message: { chain_id: 988 } });
  assert.equal((await result).error.code, 'SUBSCRIPTION_PROTOCOL');
  assert.equal(seen.length, 1);
});

test('pushed long integers remain lossless and header chain is checked', async () => {
  const seen = [];
  const f = fixture([{ type: 1 }], (event) => seen.push(event));
  f.socket.open();
  f.socket.frame('{"type":1,"message":{"chain_id":0,"seq":9007199254740993,"close_time":9007199254740993123}}');
  assert.equal(seen[0].message.seq, 9007199254740993n);
  assert.equal(seen[0].message.close_time, 9007199254740993123n);
  f.controller.abort();
  assert.deepEqual((await f.result).data, { events: 1 });
});

for (const type of [2, 3, 4]) test(`subscription type ${type} dispatches data without treating it as final transaction state`, async () => {
  const seen = [];
  const f = fixture([{ type, message: [address] }], (event) => seen.push(event));
  f.socket.open(); f.socket.frame({ type, message: { hash: 'synthetic-hash', error_code: 0, tx: 'opaque text is data' } });
  assert.equal(seen[0].type, type);
  assert.equal(seen[0].message.error_code, 0n);
  f.socket.dispatchEvent(new Event('close'));
  assert.equal((await f.result).status, 'indeterminate');
});

for (const frame of ['not-json', { type: -1, message: 'PRIVATE_REMOTE_CANARY' }, { type: 2, message: {} }, { type: 1, message: { chain_id: 988 } }, { type: 1, message: {} }, { type: 1, message: 'wrong-shape' }, { type: 0, message: 'not-pong' }]) test(`unexpected frame stops the stream without emitting remote error text: ${JSON.stringify(frame)}`, async () => {
  const seen = [];
  const f = fixture([{ type: 1 }], (event) => seen.push(event));
  f.socket.open(); f.socket.frame(frame);
  const result = await f.result;
  assert.equal(result.status, 'indeterminate');
  assert.equal(seen.length, 0);
  assert.ok(!JSON.stringify(result).includes('PRIVATE_REMOTE_CANARY'));
  assert.equal(f.socket.closed, 1);
});

test('non-text frames are rejected', async () => {
  const f = fixture(); f.socket.open();
  f.socket.dispatchEvent(new MessageEvent('message', { data: new Uint8Array([1]) }));
  assert.equal((await f.result).error.code, 'SUBSCRIPTION_PROTOCOL');
});

for (const kind of ['error', 'close']) test(`${kind} stops once without reconnect and removes listeners`, async () => {
  let received = 0;
  const f = fixture([{ type: 1 }], () => received++); f.socket.open();
  f.socket.dispatchEvent(new Event(kind));
  assert.equal((await f.result).status, 'indeterminate');
  f.socket.frame({ type: 1, message: { chain_id: 0 } });
  f.controller.abort();
  assert.equal(received, 0);
  assert.equal(f.connections.length, 1);
  assert.equal(f.socket.closed, 1);
});

test('connect exception is redacted', async () => {
  const service = new BopSubscriptions(config, () => { throw new Error('SECRET_CANARY'); });
  const result = await service.watch([{ type: 1 }], () => {}, new AbortController().signal);
  assert.equal(result.status, 'indeterminate');
  assert.ok(!JSON.stringify(result).includes('SECRET_CANARY'));
});

test('opening has a finite timeout', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const f = fixture();
  t.mock.timers.tick(15000);
  assert.equal((await f.result).error.code, 'SUBSCRIPTION_TIMEOUT');
});

test('heartbeat pings every five seconds; pong refreshes liveness and is not a business event', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout', 'setInterval', 'Date'] });
  const f = fixture(); f.socket.open();
  t.mock.timers.tick(5000);
  assert.equal(f.socket.sent.filter((item) => item.type === 0).length, 2);
  f.socket.frame({ type: 0, message: 'pong' });
  t.mock.timers.tick(5000);
  assert.equal(f.socket.closed, 0);
  t.mock.timers.tick(5000);
  const result = await f.result;
  assert.equal(result.error.code, 'SUBSCRIPTION_HEARTBEAT');
  assert.equal(result.data.events, 0);
});

test('send failure stops without leaking an exception or leaving timers', async () => {
  const f = fixture(); f.socket.send = () => { throw new Error('SECRET_CANARY'); }; f.socket.open();
  assert.equal((await f.result).error.code, 'SUBSCRIPTION_SEND');
  assert.equal(f.socket.closed, 1);
});

test('consumer failure stops and synchronous cancellation counts the delivered event', async () => {
  const failed = fixture([{ type: 1 }], () => { throw new Error('SECRET_CANARY'); });
  failed.socket.open(); failed.socket.frame({ type: 1, message: { chain_id: 0 } });
  assert.equal((await failed.result).status, 'failed');
  const cancelled = fixture([{ type: 1 }], () => cancelled.controller.abort());
  cancelled.socket.open(); cancelled.socket.frame({ type: 1, message: { chain_id: 0 } });
  assert.deepEqual(await cancelled.result, { status: 'cancelled', data: { events: 1 } });
});

test('bounded collection accepts lossless CLI integers and stops at event limit', async () => {
  const socket = new Socket();
  let connections = 0;
  const service = new BopSubscriptions(config, () => { connections++; return socket; });
  const pending = service.collect({ requests: [{ type: 1n }], durationMs: 1000n, maxEvents: 1n });
  socket.open();
  socket.frame('{"type":1,"message":{"chain_id":0,"seq":9007199254740993}}');
  socket.frame({ type: 1, message: { chain_id: 0 } });
  const result = await pending;
  assert.equal(result.status, 'ok');
  assert.equal(result.data.stopReason, 'max-events');
  assert.equal(result.data.events.length, 1);
  assert.equal(result.data.events[0].message.seq, 9007199254740993n);
  assert.equal(result.data.complete, false);
  assert.equal(result.data.finalStateVerified, false);
  assert.equal(socket.closed, 1);
  assert.equal(connections, 1);
});

test('bounded duration stops and clears connection even without opening', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const socket = new Socket();
  const service = new BopSubscriptions(config, () => socket);
  const pending = service.collect({ requests: [{ type: 1 }], durationMs: 10, maxEvents: 2 });
  t.mock.timers.tick(10);
  const result = await pending;
  assert.equal(result.status, 'ok');
  assert.equal(result.data.stopReason, 'duration');
  assert.deepEqual(result.data.events, []);
  assert.equal(socket.closed, 1);
});

test('bounded collection preserves partial data and indeterminate disconnection', async () => {
  const socket = new Socket();
  const pending = new BopSubscriptions(config, () => socket).collect({ requests: [{ type: 1 }], durationMs: 1000, maxEvents: 2 });
  socket.open(); socket.frame({ type: 1, message: { chain_id: 0 } });
  socket.dispatchEvent(new Event('error'));
  const result = await pending;
  assert.equal(result.status, 'indeterminate');
  assert.equal(result.data.stopReason, 'connection-stopped');
  assert.equal(result.data.events.length, 1);
  assert.equal(result.error.code, 'SUBSCRIPTION_CONNECTION');
});

test('bounded collection validates all inputs before connecting', async () => {
  let connections = 0;
  const service = new BopSubscriptions(config, () => { connections++; return new Socket(); });
  const valid = { requests: [{ type: 1 }], durationMs: 10, maxEvents: 2 };
  for (const change of [{ durationMs: 0 }, { durationMs: 60001 }, { maxEvents: 0 }, { maxEvents: 101 }, { maxEvents: 1.5 }, { credentials: {} }, { requests: [{ type: 2, message: ['bad'] }] }, { requests: [{ type: 1 }, { type: 1 }] }]) await assert.rejects(service.collect({ ...valid, ...change }), { code: 'SUBSCRIPTION_INPUT' });
  assert.equal(connections, 0);
});

test('oversized frames stop before delivery and cumulative output is bounded', async () => {
  const oversized = fixture(); oversized.socket.open();
  oversized.socket.frame({ type: 1, message: { chain_id: 0, text: 'a'.repeat(1048576) } });
  assert.equal((await oversized.result).error.code, 'SUBSCRIPTION_PROTOCOL');
  const socket = new Socket();
  const pending = new BopSubscriptions(config, () => socket).collect({ requests: [{ type: 1 }], durationMs: 1000, maxEvents: 10 });
  socket.open();
  for (let i = 0; i < 3; i++) socket.frame({ type: 1, message: { chain_id: 0, text: 'a'.repeat(500000) } });
  const result = await pending;
  assert.equal(result.data.stopReason, 'byte-limit');
  assert.equal(result.data.events.length, 2);
  assert.equal(socket.closed, 1);
});
