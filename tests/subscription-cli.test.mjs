import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { main } from '../dist/cli.js';

test('watch CLI uses configured WSS without credentials, HTTP or writes', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'astron-watch-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const config = join(dir, 'config.json');
  const input = join(dir, 'input.json');
  await writeFile(config, JSON.stringify({ network: { family: 'astron-international', name: 'synthetic' }, bop: { url: 'https://mock.invalid', subscriptionUrl: 'wss://mock.invalid/events' } }));
  await writeFile(input, JSON.stringify({ requests: [{ type: 1 }], durationMs: 1000, maxEvents: 1 }));
  const seen = [];
  let closed = 0;
  class MockSocket extends EventTarget {
    constructor(url) { super(); seen.push(url); queueMicrotask(() => this.dispatchEvent(new Event('open'))); }
    send(body) {
      const frame = JSON.parse(body);
      if (frame.type === 1) queueMicrotask(() => this.dispatchEvent(new MessageEvent('message', { data: '{"type":1,"message":{"chain_id":0,"seq":9007199254740993}}' })));
    }
    close() { closed++; }
  }
  t.mock.method(globalThis, 'fetch', () => { throw new Error('HTTP must not be used'); });
  const original = globalThis.WebSocket;
  globalThis.WebSocket = MockSocket;
  t.after(() => { globalThis.WebSocket = original; });
  const args = ['bop', 'watch', '--config', config, '--input', input];
  const result = await main(args);
  assert.equal(result.status, 'ok');
  assert.equal(result.data.events[0].message.seq, 9007199254740993n);
  assert.equal(result.data.finalStateVerified, false);
  assert.equal(closed, 1);
  assert.deepEqual(seen, ['wss://mock.invalid/events']);
  await assert.rejects(main([...args, '--allow-agent-secrets']), { code: 'SECRET_SCOPE' });
  await writeFile(input, JSON.stringify({ requests: [{ type: 1 }], durationMs: 1, maxEvents: 1, token: 'synthetic' }));
  await assert.rejects(main(args), { code: 'SECRET_INPUT' });
  assert.equal(seen.length, 1);
});
