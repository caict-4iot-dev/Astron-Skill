import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { main } from '../dist/cli.js';
import { Evidence } from '../dist/evidence.js';
import { Http } from '../dist/http.js';

const config = { network: { family: 'astron-international', name: 'mock', expectedChainId: '987' }, evidence: { url: 'https://mock.invalid/gateway', contract: { version: 'demo-20260908', confirmed: true, tokenHeader: 'accessToken', hash: 'sha256', fileNameMax: 40 } } };
async function run(t, route, params, handler, consent = true) {
  const dir = await mkdtemp(join(tmpdir(), 'astron-evidence-read-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const input = join(dir, 'input.json');
  const configuration = join(dir, 'config.json');
  await writeFile(input, JSON.stringify({ credentials: { apiKey: 'synthetic-key', apiSecret: 'synthetic-secret' }, route, ...(params === undefined ? {} : { params }) }));
  await writeFile(configuration, JSON.stringify(config));
  const original = globalThis.fetch;
  t.after(() => { globalThis.fetch = original; });
  const calls = [];
  globalThis.fetch = async (url, options) => {
    calls.push({ url: String(url), ...options });
    if (String(url).endsWith('/bid/auth')) return Response.json({ errorCode: 0, data: { accessToken: 'synthetic-token' } });
    return handler(String(url), options);
  };
  const result = await main(['evidence', 'read', ...(consent ? ['--allow-agent-secrets'] : []), '--config', configuration, '--input', input]);
  return { result, calls, dir };
}

for (const state of [0, 1, 2, 3]) test(`evidence CLI preserves platform state ${state}`, async (t) => {
  const { result, calls } = await run(t, 'status', { requestNo: 'synthetic-request' }, () => Response.json({ errorCode: 0, data: { state } }));
  assert.equal(result.status, ['pending', 'ok', 'failed', 'pending'][state]);
  assert.equal(calls.length, 2);
  assert.equal(calls[1].headers.accessToken, 'synthetic-token');
  assert.equal(calls[1].url.endsWith('/stateByRequestNo'), true);
});

test('evidence CLI requires consent and rejects write routes and invalid pagination before login', async (t) => {
  await assert.rejects(run(t, 'balance', undefined, () => assert.fail('no network'), false), { code: 'AGENT_SECRET_CONSENT' });
  for (const [route, params] of [['submit', {}], ['list', { currentPage: true, pageSize: 1 }], ['list', { currentPage: 1, pageSize: 101 }], ['info', { requestNo: 'x', token: 'synthetic-token' }]]) {
    const { result, calls } = await run(t, route, params, () => assert.fail('no network'));
    assert.equal(result.status, 'failed');
    assert.equal(calls.length, 0);
  }
});

test('evidence CLI removes credential and session token echoes from read results', async (t) => {
  const { result } = await run(t, 'info', { requestNo: 'synthetic-request' }, () => Response.json({ errorCode: 0, data: { echo: 'synthetic-key/synthetic-secret/synthetic-token' } }));
  assert.equal(result.data.echo, '[REDACTED]/[REDACTED]/[REDACTED]');
});

test('evidence CLI list accepts lossless JSON integer parameters', async (t) => {
  const { result, calls } = await run(t, 'list', { currentPage: 1, pageSize: 20, source: 0 }, () => Response.json({ errorCode: 0, data: { recordInfos: [] } }));
  assert.equal(result.status, 'ok');
  assert.deepEqual(JSON.parse(calls[1].body), { currentPage: 1, pageSize: 20, source: 0 });
});

for (const code of [3001, 3014]) test(`evidence CLI error ${code} does not relogin or replay`, async (t) => {
  const { result, calls } = await run(t, 'balance', undefined, () => Response.json({ errorCode: code }));
  assert.equal(result.status, 'failed');
  assert.equal(result.error.code, `EVIDENCE_${code}`);
  assert.equal(calls.length, 2);
});

test('evidence CLI certificate requires successful state and refuses to overwrite output', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'astron-certificate-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const output = join(dir, 'certificate.pdf');
  const handler = (url) => url.endsWith('/stateByRequestNo') ? Response.json({ errorCode: 0, data: { state: 1 } }) : new Response('%PDF-1.7\nsynthetic', { headers: { 'content-type': 'application/pdf' } });
  assert.equal((await run(t, 'certificate', { requestNo: 'synthetic-request', output }, handler)).result.status, 'ok');
  assert.match(await readFile(output, 'utf8'), /^%PDF-/);
  assert.equal((await run(t, 'certificate', { requestNo: 'synthetic-request', output }, handler)).result.status, 'failed');
});

test('failed evidence reauthentication clears the old session and explicit clear blocks requests', async () => {
  let logins = 0;
  let reads = 0;
  const evidence = new Evidence(config, new Http(async (url) => {
    if (String(url).endsWith('/bid/auth')) return Response.json(++logins === 2 ? { errorCode: 1 } : { errorCode: 0, data: { accessToken: 'synthetic-token' } });
    reads++;
    return Response.json({ errorCode: 0, data: {} });
  }));
  await evidence.login('synthetic-key', 'synthetic-secret');
  await assert.rejects(evidence.login('synthetic-key', 'synthetic-secret'));
  await assert.rejects(evidence.balance(), { code: 'SESSION' });
  await evidence.login('synthetic-key', 'synthetic-secret');
  evidence.clearSession();
  await assert.rejects(evidence.balance(), { code: 'SESSION' });
  assert.equal(reads, 0);
});
