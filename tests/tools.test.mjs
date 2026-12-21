import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, writeFile, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import encryption from '@caict-bif/bif-encryption';
import { hashFile, encoding, publicIdentity, verifySignature } from '../dist/offline.js';
import { compileSolidity, checkJavaScript } from '../dist/contracts.js';
import { search, sources } from '../dist/knowledge.js';
import { main } from '../dist/cli.js';
import { Evidence, prepareEvidence, operationStatus, localOperationStatus } from '../dist/evidence.js';
import { Http } from '../dist/http.js';
import { configSchema } from '../dist/config.js';
import { localStateFixture } from './local-state-fixture.mjs';
import { localStateDirectory, checkLocalRecord } from '../dist/keystore-files.js';

const config = configSchema.parse({ network: { family: 'astron-international', name: 'mock-international', expectedChainId: '987' }, evidence: { url: 'https://mock.invalid/gateway', contract: { version: 'demo-20260908', confirmed: true, tokenHeader: 'accessToken', hash: 'sha256', fileNameMax: 40 } } });
const synthetic = encryption.privateKeyManagerByKey(encryption.getEncPrivateKeyByRaw(Array(32).fill(3), encryption.CRYPTO_ED25519));
async function temporary(t) { const dir = await mkdtemp(join(tmpdir(), 'astron-test-')); t.after(() => rm(dir, { recursive: true, force: true })); return dir; }
function service(handler) {
  const calls = [];
  const evidence = new Evidence(config, new Http(async (url, options) => {
    calls.push({ url: String(url), ...options });
    if (String(url).endsWith('/bid/auth')) return Response.json({ errorCode: 0, data: { accessToken: 'synthetic-token' } });
    return handler(String(url), options);
  }));
  return { evidence, calls };
}
async function plan(t) { const dir = await temporary(t); const path = join(dir, 'evidence.bin'); await writeFile(path, Buffer.from([0, 255, 13, 10])); return { dir, path, value: await prepareEvidence(config, path, synthetic.encAddress) }; }

test('evidence requires literal true confirmation and preserves no receipt on cancellation', async (t) => {
  const { dir, value } = await plan(t);
  const { evidence, calls } = service(() => { assert.fail('must not submit'); });
  await evidence.login('synthetic-key', 'synthetic-secret');
  for (const answer of ['true', 1, {}, undefined, false]) {
    const journal = join(dir, 'cancelled.json');
    assert.equal((await evidence.execute(value, journal, async () => answer)).status, 'cancelled');
    await assert.rejects(readFile(journal), { code: 'ENOENT' });
  }
  assert.equal(calls.length, 1);
});

test('evidence reauthentication during confirmation invalidates execution even with the same token', async (t) => {
  const { dir, value } = await plan(t);
  const { evidence, calls } = service(() => { assert.fail('must not submit'); });
  await evidence.login('synthetic-key', 'synthetic-secret');
  const journal = join(dir, 'changed-session.json');
  await assert.rejects(evidence.execute(value, journal, async () => {
    await evidence.login('other-synthetic-key', 'other-synthetic-secret');
    return true;
  }), { code: 'SESSION_CHANGED' });
  await assert.rejects(readFile(journal), { code: 'ENOENT' });
  assert.equal(calls.length, 2);
});

test('cleared evidence session cannot be restored by a delayed authentication response', async () => {
  let respond;
  const evidence = new Evidence(config, new Http(() => new Promise((resolve) => { respond = resolve; })));
  const pending = evidence.login('synthetic-key', 'synthetic-secret');
  evidence.clearSession();
  respond(Response.json({ errorCode: 0, data: { accessToken: 'old-synthetic-token' } }));
  await assert.rejects(pending, { code: 'SESSION_CHANGED' });
  await assert.rejects(evidence.balance(), { code: 'SESSION' });
});

test('overlapping evidence logins cannot replace the newer session with an older response', async () => {
  const pending = [];
  const tokens = [];
  const evidence = new Evidence(config, new Http(async (url, options) => {
    if (String(url).endsWith('/bid/auth')) return new Promise((resolve) => pending.push(resolve));
    tokens.push(options.headers.accessToken);
    return Response.json({ errorCode: 0, data: {} });
  }));
  const first = evidence.login('first-synthetic-key', 'synthetic-secret');
  const second = evidence.login('second-synthetic-key', 'synthetic-secret');
  pending[1](Response.json({ errorCode: 0, data: { accessToken: 'new-synthetic-token' } }));
  await second;
  pending[0](Response.json({ errorCode: 0, data: { accessToken: 'old-synthetic-token' } }));
  await assert.rejects(first, { code: 'SESSION_CHANGED' });
  await evidence.balance();
  assert.deepEqual(tokens, ['new-synthetic-token']);
});

test('fixed local evidence journal is checked before submission and the same operation cannot replay', async (t) => {
  await localStateFixture(t);
  const { value } = await plan(t);
  const journal = join(localStateDirectory(), 'evidence', `${value.operationId}.json`);
  const { evidence, calls } = service(async () => {
    await checkLocalRecord(journal);
    assert.equal((await operationStatus(journal)).status, 'indeterminate');
    return Response.json({ errorCode: 0, data: { requestNo: 'synthetic-request' } });
  });
  await evidence.login('synthetic-key', 'synthetic-secret');
  assert.equal((await evidence.executeLocal(value, async () => true)).status, 'pending');
  await checkLocalRecord(journal);
  assert.equal((await operationStatus(journal)).requestNo, 'synthetic-request');
  await assert.rejects(evidence.executeLocal(value, async () => true), { code: 'JOURNAL' });
  assert.equal(calls.filter((c) => c.url.endsWith('/fileRecord')).length, 1);
});

for (const fault of ['invalid-pdf', 'timeout', 'existing-file']) test(`successful evidence survives certificate ${fault} and download-only recovery`, async (t) => {
  await localStateFixture(t);
  const { value, path, dir } = await plan(t);
  const output = join(dir, 'certificate.pdf');
  const pdf = '%PDF-1.7\nsynthetic-certificate';
  let downloads = 0;
  const { evidence, calls } = service((url, options) => {
    if (url.endsWith('/fileRecord')) return Response.json({ errorCode: 0, data: { requestNo: 'synthetic-request' } });
    assert.equal(JSON.parse(options.body).requestNo, 'synthetic-request');
    if (url.endsWith('/stateByRequestNo')) return Response.json({ errorCode: 0, data: { state: 1 } });
    assert.ok(url.endsWith('/download/pdf'));
    downloads++;
    if (downloads === 1 && fault === 'timeout') throw new Error('synthetic download timeout');
    if (downloads === 1 && fault === 'invalid-pdf') return Response.json({ errorCode: 3011 });
    return new Response(pdf, { headers: { 'content-type': 'application/pdf' } });
  });
  await evidence.login('synthetic-key', 'synthetic-secret');
  assert.equal((await evidence.executeFileLocal(value, path, async () => true)).status, 'pending');
  assert.equal((await evidence.statusLocal(value.operationId)).status, 'ok');
  const journal = join(localStateDirectory(), 'evidence', `${value.operationId}.json`);
  const receipt = await readFile(journal, 'utf8');
  if (fault === 'existing-file') await writeFile(output, 'user-owned-existing-content');
  await assert.rejects(evidence.certificate('synthetic-request', output));
  assert.equal(await readFile(journal, 'utf8'), receipt);
  assert.equal((await evidence.statusLocal(value.operationId)).status, 'ok');
  if (fault === 'existing-file') assert.equal(await readFile(output, 'utf8'), 'user-owned-existing-content');
  else await assert.rejects(readFile(output), { code: 'ENOENT' });
  const recovered = fault === 'existing-file' ? join(dir, 'recovered.pdf') : output;
  assert.equal((await evidence.certificate('synthetic-request', recovered)).output, recovered);
  assert.equal(await readFile(recovered, 'utf8'), pdf);
  assert.equal(await readFile(journal, 'utf8'), receipt);
  await assert.rejects(evidence.executeFileLocal(value, path, async () => true), { code: 'JOURNAL' });
  assert.equal(calls.filter((call) => call.url.endsWith('/fileRecord')).length, 1);
  assert.equal(downloads, 2);
});

test('file-bound local evidence checks bytes and retains no source path in receipt', async (t) => {
  await localStateFixture(t);
  const { value, path } = await plan(t);
  const { evidence, calls } = service(() => Response.json({ errorCode: 0, data: { requestNo: 'synthetic-request' } }));
  await evidence.login('synthetic-key', 'synthetic-secret');
  assert.equal((await evidence.executeFileLocal(value, path, async (summary) => {
    assert.deepEqual(summary, value);
    return true;
  })).status, 'pending');
  const receipt = await localOperationStatus(value.operationId);
  assert.equal(receipt.fileHash, value.fileHash);
  assert.ok(!JSON.stringify(receipt).includes(path));
  assert.deepEqual(JSON.parse(calls.at(-1).body), { fileHash: value.fileHash, fileName: value.fileName, address: value.address });
  assert.equal(calls.filter((call) => call.url.endsWith('/fileRecord')).length, 1);
});

for (const timing of ['before', 'confirmation', 'missing']) test(`file-bound evidence stops ${timing} file change without journaling or sending`, async (t) => {
  await localStateFixture(t);
  const { value, path } = await plan(t);
  const { evidence, calls } = service(() => { assert.fail('must not submit'); });
  await evidence.login('synthetic-key', 'synthetic-secret');
  if (timing === 'before') await writeFile(path, 'changed-before-confirmation');
  if (timing === 'missing') await rm(path);
  await assert.rejects(evidence.executeFileLocal(value, path, async () => {
    assert.equal(timing, 'confirmation');
    await writeFile(path, 'changed-during-confirmation');
    return true;
  }), timing === 'missing' ? { code: 'ENOENT' } : { code: 'FILE_CHANGED' });
  await assert.rejects(readFile(join(localStateDirectory(), 'evidence', `${value.operationId}.json`)), { code: 'ENOENT' });
  assert.equal(calls.length, 1);
});

test('file-bound evidence cancellation does not re-read a removed file', async (t) => {
  await localStateFixture(t);
  const { value, path } = await plan(t);
  const { evidence, calls } = service(() => { assert.fail('must not submit'); });
  await evidence.login('synthetic-key', 'synthetic-secret');
  assert.equal((await evidence.executeFileLocal(value, path, async () => {
    await rm(path);
    return false;
  })).status, 'cancelled');
  await assert.rejects(readFile(join(localStateDirectory(), 'evidence', `${value.operationId}.json`)), { code: 'ENOENT' });
  assert.equal(calls.length, 1);
});

test('unsafe fixed evidence directory prevents confirmation and submission', async (t) => {
  await localStateFixture(t);
  const { value } = await plan(t);
  const { evidence, calls } = service(() => { assert.fail('must not submit'); });
  await evidence.login('synthetic-key', 'synthetic-secret');
  await mkdir(localStateDirectory(), { mode: 0o755 });
  await assert.rejects(evidence.executeLocal(value, async () => { assert.fail('must not confirm'); }), { code: 'STATE_PERMISSIONS' });
  assert.equal(calls.length, 1);
});

test('local operation CLI reads the fixed receipt without network or credentials', async (t) => {
  await localStateFixture(t);
  const { dir, value } = await plan(t);
  const { evidence, calls } = service(() => Response.json({ errorCode: 0, data: { requestNo: 'synthetic-request' } }));
  await evidence.login('synthetic-key', 'synthetic-secret');
  await evidence.executeLocal(value, async () => true);
  const input = join(dir, 'input.json');
  await writeFile(input, JSON.stringify({ operationId: value.operationId }));
  const result = await main(['operation', 'local-status', '--input', input]);
  assert.equal(result.status, 'ok');
  assert.equal(result.data.status, 'pending');
  assert.equal(result.data.requestNo, 'synthetic-request');
  assert.equal(calls.length, 2);
  await writeFile(input, JSON.stringify({ operationId: value.operationId, file: 'ignored.json' }));
  await assert.rejects(main(['operation', 'local-status', '--input', input]), { code: 'INPUT' });
});

for (const state of [0, 1, 2, 3]) test(`fixed receipt recovery queries state ${state} without resubmission`, async (t) => {
  await localStateFixture(t);
  const { value } = await plan(t);
  const { evidence, calls } = service((url) => Response.json({ errorCode: 0, data: url.endsWith('/fileRecord') ? { requestNo: 'synthetic-request' } : { state } }));
  await evidence.login('synthetic-key', 'synthetic-secret');
  await evidence.executeLocal(value, async () => true);
  const before = await localOperationStatus(value.operationId);
  const result = await evidence.statusLocal(value.operationId);
  assert.equal(result.operationId, value.operationId);
  assert.equal(result.status, ['pending', 'ok', 'failed', 'pending'][state]);
  assert.deepEqual(await localOperationStatus(value.operationId), before);
  assert.equal(calls.filter((c) => c.url.endsWith('/fileRecord')).length, 1);
  assert.equal(calls.at(-1).url.endsWith('/stateByRequestNo'), true);
  assert.deepEqual(JSON.parse(calls.at(-1).body), { requestNo: 'synthetic-request' });
});

test('unknown submission receipt remains indeterminate without guessing requestNo or sending again', async (t) => {
  await localStateFixture(t);
  const { value } = await plan(t);
  const { evidence, calls } = service(() => { throw new Error('synthetic-timeout'); });
  await evidence.login('synthetic-key', 'synthetic-secret');
  await assert.rejects(evidence.executeLocal(value, async () => true), (error) => error.status === 'indeterminate');
  const result = await evidence.statusLocal(value.operationId);
  assert.equal(result.status, 'indeterminate');
  assert.equal(result.data.fileHash, value.fileHash);
  assert.equal(calls.length, 2);
});

test('local receipt recovery rejects wrong deployment, identifier and malformed records before querying', async (t) => {
  await localStateFixture(t);
  const { value } = await plan(t);
  const { evidence, calls } = service(() => Response.json({ errorCode: 0, data: { requestNo: 'synthetic-request' } }));
  await evidence.login('synthetic-key', 'synthetic-secret');
  await evidence.executeLocal(value, async () => true);
  const journal = join(localStateDirectory(), 'evidence', `${value.operationId}.json`);
  const original = await localOperationStatus(value.operationId);
  await assert.rejects(localOperationStatus('../outside'), { code: 'OPERATION_ID' });
  await assert.rejects(localOperationStatus('00000000-0000-4000-8000-000000000000'), { code: 'JOURNAL' });
  await writeFile(journal, JSON.stringify({ ...original, endpoint: 'https://other.invalid' }));
  await assert.rejects(evidence.statusLocal(value.operationId), { code: 'PLAN' });
  await writeFile(journal, JSON.stringify({ ...original, chainId: '988' }));
  await assert.rejects(evidence.statusLocal(value.operationId), { code: 'PLAN' });
  await writeFile(journal, JSON.stringify({ ...original, operationId: '00000000-0000-4000-8000-000000000000' }));
  await assert.rejects(localOperationStatus(value.operationId), { code: 'JOURNAL' });
  await writeFile(journal, '{"apiSecret":"SYNTHETIC_CANARY"}');
  await assert.rejects(localOperationStatus(value.operationId), (error) => error.code === 'JOURNAL' && !error.message.includes('SYNTHETIC_CANARY'));
  assert.equal(calls.length, 2);
});

test('unsafe fixed directory blocks local receipt reading and remote recovery', async (t) => {
  await localStateFixture(t);
  const { value } = await plan(t);
  await mkdir(localStateDirectory(), { mode: 0o755 });
  const { evidence, calls } = service(() => { assert.fail('must not query'); });
  await assert.rejects(localOperationStatus(value.operationId), { code: 'STATE_PERMISSIONS' });
  await assert.rejects(evidence.statusLocal(value.operationId), { code: 'STATE_PERMISSIONS' });
  assert.equal(calls.length, 0);
});

test('hash raw binary bytes and preserve large file byte count as string', async (t) => {
  const dir = await temporary(t);
  const path = join(dir, 'abc'); await writeFile(path, 'abc');
  assert.deepEqual(await hashFile(path), { algorithm: 'sha256', hash: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', bytes: '3' });
  await writeFile(path, 'a\r\nb'); const crlf = await hashFile(path);
  await writeFile(path, 'a\nb'); assert.notEqual((await hashFile(path)).hash, crlf.hash);
});
test('encoding is strict rather than Buffer silently accepting malformed input', () => {
  assert.equal(encoding('Astron', 'utf8', 'hex'), '417374726f6e');
  assert.equal(encoding('417374726f6e', 'hex', 'utf8'), 'Astron');
  for (const value of ['f', '0g']) assert.throws(() => encoding(value, 'hex', 'utf8'));
  assert.throws(() => encoding('YWJj!', 'base64', 'hex'));
  assert.throws(() => encoding('ff', 'hex', 'utf8'));
});
for (const algorithm of [encryption.CRYPTO_ED25519, encryption.CRYPTO_SM2]) test(`public APIs round-trip synthetic identity/signature, algorithm ${algorithm}`, () => {
  const key = encryption.privateKeyManagerByKey(encryption.getEncPrivateKeyByRaw(Array(32).fill(3), algorithm));
  const identity = publicIdentity(key.encPublicKey);
  assert.equal(identity.address, key.encAddress);
  assert.ok(!JSON.stringify(identity).includes(key.encPrivateKey));
  const signature = encryption.sign('616263', key.encPrivateKey);
  assert.equal(verifySignature('616263', signature, key.encPublicKey), true);
  assert.equal(verifySignature('616264', signature, key.encPublicKey), false);
});
test('JavaScript syntax checks do not execute source', () => {
  assert.equal(checkJavaScript('throw new Error("must not execute")').validSyntax, true);
  assert.equal(checkJavaScript('function (').validSyntax, false);
});
test('Astron compiler produces bytecode with fixed local compiler and no external imports', () => {
  const result = compileSolidity({ language: 'Solidity', sources: { 'C.sol': { content: '// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20; contract C { uint public value; }' } }, settings: { outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object'] } } } });
  assert.equal(result.compiled, true);
  assert.match(result.compiler, /^0\.8\.21/);
  assert.ok(result.output.contracts['C.sol'].C.evm.bytecode.object.length > 0);
  assert.equal(compileSolidity({ language: 'Solidity', sources: { 'C.sol': { content: 'pragma solidity ^0.8.21; contract C {}' } } }).compiled, false);
  assert.equal(compileSolidity({ language: 'Solidity', sources: { 'C.sol': { content: 'pragma solidity ^0.8.20; import "https://evil.invalid/C.sol";' } } }).compiled, false);
  assert.throws(() => compileSolidity({ language: 'Solidity', sources: { 'C.sol': { urls: ['file:///secret'] } } }));
});
test('knowledge returns actual excerpts and source index, not fixed canned questions', async () => {
  const hits = await search('星火令');
  assert.ok(hits.length > 0);
  assert.ok(hits.some((hit) => hit.snippet.includes('balance')));
  assert.ok(hits.every((hit) => hit.line > 0 && hit.file.endsWith('.md')));
  assert.equal((await sources()).scope, 'astron-international');
});
test('CLI emits one parseable JSON result and does not request network for offline work', () => {
  const child = spawnSync(process.execPath, ['scripts/astron.mjs', '--help'], { encoding: 'utf8', cwd: new URL('../', import.meta.url) });
  assert.equal(child.status, 0, child.stderr);
  assert.equal(child.stderr, '');
  assert.equal(JSON.parse(child.stdout).status, 'ok');
});
test('CLI refuses secret JSON and does not echo it', async (t) => {
  const dir = await temporary(t); const path = join(dir, 'input.json'); await writeFile(path, JSON.stringify({ apiSecret: 'SECRET_CANARY' }));
  const child = spawnSync(process.execPath, ['scripts/astron.mjs', 'offline', 'amount', '--input', path], { encoding: 'utf8', cwd: new URL('../', import.meta.url) });
  assert.equal(child.status, 1);
  assert.equal(JSON.parse(child.stdout).error.code, 'SECRET_INPUT');
  assert.ok(!(child.stdout + child.stderr).includes('SECRET_CANARY'));
});
test('CLI does not expose missing signing capability as successful', async () => {
  const status = (await main(['did', 'status'])).data;
  assert.equal(status.implemented, true);
  assert.equal(status.readAdapterImplemented, true);
  assert.equal(status.writeAdapterImplemented, true);
  assert.equal(status.verificationImplemented, true);
  assert.equal(status.remoteCliEnabled, true);
  assert.equal(status.queries.length, 11);
  assert.equal(status.writeActions.length, 5);
  assert.deepEqual(status.routeModes, ['standard', 'issuer-portal']);
  await assert.rejects(main(['bop', 'submitTransaction']), (error) => error.status === 'needs_input');
});
test('prepare evidence is local, binds destination/profile, and excludes file contents', async (t) => {
  const { value } = await plan(t);
  assert.equal(value.endpoint, config.evidence.url);
  assert.equal(value.fileHash.length, 64);
  assert.equal(value.address, synthetic.encAddress);
  assert.deepEqual(value.contract, config.evidence.contract);
  assert.ok(!('content' in value));
});
test('confirmation cancellation never submits or creates a journal', async (t) => {
  const { dir, value } = await plan(t);
  const { evidence, calls } = service(() => { throw new Error('must not submit'); });
  await evidence.login('synthetic-api-key', 'synthetic-api-secret');
  const result = await evidence.execute(value, join(dir, 'journal.json'), async () => false);
  assert.equal(result.status, 'cancelled');
  assert.equal(calls.length, 1);
});
test('submission is pending, receipt survives, and existing operation cannot replay', async (t) => {
  const { dir, value } = await plan(t); const journal = join(dir, 'journal.json');
  const { evidence, calls } = service(() => Response.json({ errorCode: 0, data: { requestNo: 'request-1' } }));
  await evidence.login('synthetic-api-key', 'synthetic-api-secret');
  assert.equal((await evidence.execute(value, journal, async () => true)).status, 'pending');
  assert.equal((await operationStatus(journal)).requestNo, 'request-1');
  assert.ok(!(await readFile(journal, 'utf8')).includes('synthetic-api-secret'));
  await assert.rejects(evidence.execute(value, journal, async () => true), (error) => error.code === 'JOURNAL');
  assert.equal(calls.length, 2);
  assert.equal(calls[1].headers.accessToken, 'synthetic-token');
});
test('evidence target stays fixed even if caller mutates configuration during confirmation', async (t) => {
  const { dir, value } = await plan(t);
  const supplied = structuredClone(config);
  const calls = [];
  const evidence = new Evidence(supplied, new Http(async (url) => {
    calls.push(String(url));
    return Response.json({ errorCode: 0, data: String(url).endsWith('/bid/auth') ? { accessToken: 'synthetic-token' } : { requestNo: 'request-1' } });
  }));
  await evidence.login('synthetic-api-key', 'synthetic-api-secret');
  const result = await evidence.execute(value, join(dir, 'journal.json'), async () => {
    supplied.evidence.url = 'https://other.invalid/changed';
    supplied.network.expectedChainId = '988';
    return true;
  });
  assert.equal(result.status, 'pending');
  assert.deepEqual(calls, ['https://mock.invalid/gateway/astron/bid/auth', 'https://mock.invalid/gateway/astron/api/fileRecord']);
});
test('evidence validates international configuration before authentication', () => {
  for (const changed of [
    { ...config, network: { ...config.network, family: 'domestic' } },
    { ...config, evidence: { ...config.evidence, url: 'http://mock.invalid' } }
  ]) assert.throws(() => new Evidence(changed), { code: 'CONFIG' });
});
test('evidence record is complete before submission and concurrent same-record execution sends once', async (t) => {
  const { dir, value } = await plan(t);
  const journal = join(dir, 'journal.json');
  let submissions = 0;
  const { evidence } = service(async () => {
    submissions++;
    const record = await operationStatus(journal);
    assert.equal(record.status, 'indeterminate');
    assert.equal(record.fileHash, value.fileHash);
    assert.equal(record.operationId, value.operationId);
    return Response.json({ errorCode: 0, data: { requestNo: 'request-1' } });
  });
  await evidence.login('synthetic-api-key', 'synthetic-api-secret');
  const results = await Promise.allSettled([evidence.execute(value, journal, async () => true), evidence.execute(value, journal, async () => true)]);
  assert.equal(results.filter((item) => item.status === 'fulfilled' && item.value.status === 'pending').length, 1);
  assert.equal(results.filter((item) => item.status === 'rejected' && item.reason.code === 'JOURNAL').length, 1);
  assert.equal(submissions, 1);
  assert.equal((await operationStatus(journal)).requestNo, 'request-1');
  assert.ok(!(await readdir(dir)).some((name) => name.endsWith('.tmp')));
});
for (const stage of ['initial-sync', 'receipt-sync', 'receipt-rename']) test(`evidence ${stage} failure preserves tracking and never replays`, async (t) => {
  const { dir, value } = await plan(t);
  const journal = join(dir, 'journal.json');
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', `
    import assert from 'node:assert/strict';
    import fs from 'node:fs/promises';
    import { syncBuiltinESMExports } from 'node:module';
    import { Evidence, operationStatus } from './dist/evidence.js';
    import { Http } from './dist/http.js';
    const stage = ${JSON.stringify(stage)};
    const journal = ${JSON.stringify(journal)};
    const plan = ${JSON.stringify(value)};
    const open = fs.open;
    fs.open = async (path, ...args) => {
      const file = await open(path, ...args);
      if ((stage === 'initial-sync' && path === journal) || (stage === 'receipt-sync' && String(path).endsWith('.tmp'))) {
        file.sync = async () => { throw new Error('SYNTHETIC_DISK_FAILURE'); };
      }
      return file;
    };
    if (stage === 'receipt-rename') fs.rename = async () => { throw new Error('SYNTHETIC_DISK_FAILURE'); };
    syncBuiltinESMExports();
    let submissions = 0;
    const evidence = new Evidence(${JSON.stringify(config)}, new Http(async (url) => {
      if (String(url).endsWith('/bid/auth')) return Response.json({ errorCode: 0, data: { accessToken: 'synthetic-token' } });
      submissions++;
      return Response.json({ errorCode: 0, data: { requestNo: 'request-1' } });
    }));
    await evidence.login('synthetic-key', 'synthetic-secret');
    if (stage === 'initial-sync') await assert.rejects(evidence.execute(plan, journal, async () => true), { code: 'JOURNAL' });
    else {
      const result = await evidence.execute(plan, journal, async () => true);
      assert.equal(result.status, 'indeterminate');
      assert.equal(result.data.requestNo, 'request-1');
    }
    const record = await operationStatus(journal);
    assert.equal(record.status, 'indeterminate');
    assert.equal(record.fileHash, plan.fileHash);
    assert.equal(record.requestNo, undefined);
    await assert.rejects(evidence.execute(plan, journal, async () => true), { code: 'JOURNAL' });
    assert.equal(submissions, stage === 'initial-sync' ? 0 : 1);
    assert.ok(!(await fs.readdir(${JSON.stringify(dir)})).some((name) => name.endsWith('.tmp')));
    console.log(JSON.stringify({ status: 'ok' }));
  `], { encoding: 'utf8', cwd: new URL('../', import.meta.url) });
  assert.equal(child.status, 0, child.stderr);
  assert.equal(child.stderr, '');
  assert.equal(JSON.parse(child.stdout).status, 'ok');
});
test('destination/profile mismatch prevents write', async (t) => {
  const { dir, value } = await plan(t);
  const { evidence, calls } = service(() => { throw new Error('must not submit'); });
  await evidence.login('synthetic-api-key', 'synthetic-api-secret');
  await assert.rejects(evidence.execute({ ...value, endpoint: 'https://other.invalid' }, join(dir, 'journal.json'), async () => true), (error) => error.code === 'PLAN');
  assert.equal(calls.length, 1);
});
for (const scenario of ['timeout', 'token-expired', 'duplicate', 'missing-requestNo']) test(`evidence ${scenario} is indeterminate and never replayed`, async (t) => {
  const { dir, value } = await plan(t); const journal = join(dir, 'journal.json');
  const { evidence, calls } = service(() => {
    if (scenario === 'timeout') throw new Error('timeout');
    return Response.json(scenario === 'missing-requestNo' ? { errorCode: 0, data: {} } : { errorCode: scenario === 'duplicate' ? 3014 : 3001 });
  });
  await evidence.login('synthetic-api-key', 'synthetic-api-secret');
  await assert.rejects(evidence.execute(value, journal, async () => true), (error) => error.status === 'indeterminate');
  assert.equal((await operationStatus(journal)).status, 'indeterminate');
  assert.equal(calls.length, 2);
});
for (const state of [0, 1, 2, 3]) test(`platform state ${state} classified correctly`, async () => {
  const { evidence } = service(() => Response.json({ errorCode: 0, data: { state } }));
  await evidence.login('synthetic-api-key', 'synthetic-api-secret');
  assert.equal((await evidence.status('request-1')).status, ['pending', 'ok', 'failed', 'pending'][state]);
});
test('unknown state shape is not silently guessed', async () => {
  const { evidence } = service(() => Response.json({ errorCode: 0, data: { status: '1' } }));
  await evidence.login('synthetic-api-key', 'synthetic-api-secret');
  await assert.rejects(evidence.status('request-1'));
});
test('matching and mismatching files are distinct', async (t) => {
  const { path, value } = await plan(t);
  const { evidence } = service(() => Response.json({ errorCode: 0, data: { fileHash: value.fileHash } }));
  await evidence.login('synthetic-api-key', 'synthetic-api-secret');
  assert.equal((await evidence.verify(path)).matches, true);
  await writeFile(path, 'changed');
  assert.equal((await evidence.verify(path, 'request-1')).matches, false);
});
for (const stage of ['write', 'sync', 'close', 'replaced-path']) test(`certificate ${stage} failure removes only its partial file and permits download recovery`, async (t) => {
  const dir = await temporary(t);
  const output = join(dir, 'certificate.pdf');
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', `
    import assert from 'node:assert/strict';
    import fs from 'node:fs/promises';
    import { syncBuiltinESMExports } from 'node:module';
    import { Evidence } from './dist/evidence.js';
    import { Http } from './dist/http.js';
    const output = ${JSON.stringify(output)};
    const stage = ${JSON.stringify(stage)};
    const open = fs.open;
    let inject = true;
    fs.open = async (path, ...args) => {
      const file = await open(path, ...args);
      if (path === output && inject) {
        inject = false;
        const method = stage === 'write' || stage === 'replaced-path' ? 'writeFile' : stage;
        const original = file[method].bind(file);
        file[method] = async (...values) => {
          file[method] = original;
          if (stage === 'write') await original('%PDF-');
          if (stage === 'replaced-path') {
            await fs.rename(output, output + '.partial');
            await fs.writeFile(output, 'user-owned-replacement');
          }
          if (stage === 'close') await original();
          throw new Error('SYNTHETIC_DISK_FAILURE');
        };
      }
      return file;
    };
    syncBuiltinESMExports();
    let downloads = 0;
    const evidence = new Evidence(${JSON.stringify(config)}, new Http(async (url) => {
      if (String(url).endsWith('/bid/auth')) return Response.json({ errorCode: 0, data: { accessToken: 'synthetic-token' } });
      if (String(url).endsWith('/stateByRequestNo')) return Response.json({ errorCode: 0, data: { state: 1 } });
      assert.ok(String(url).endsWith('/download/pdf'));
      downloads++;
      return new Response('%PDF-1.7\\nsynthetic', { headers: { 'content-type': 'application/pdf' } });
    }));
    await evidence.login('synthetic-key', 'synthetic-secret');
    await assert.rejects(evidence.certificate('request-1', output), { code: 'CERTIFICATE_FILE' });
    if (stage === 'replaced-path') assert.equal(await fs.readFile(output, 'utf8'), 'user-owned-replacement');
    else await assert.rejects(fs.stat(output), { code: 'ENOENT' });
    assert.equal((await evidence.status('request-1')).status, 'ok');
    const recovered = stage === 'replaced-path' ? output + '.recovered' : output;
    await evidence.certificate('request-1', recovered);
    assert.equal(await fs.readFile(recovered, 'utf8'), '%PDF-1.7\\nsynthetic');
    assert.equal(downloads, 2);
  `], { cwd: process.cwd(), encoding: 'utf8', timeout: 30000 });
  assert.equal(child.status, 0, child.stderr || child.stdout);
});

for (const validPdf of [true, false]) test(`certificate accepts PDF only, valid=${validPdf}`, async (t) => {
  const dir = await temporary(t); const output = join(dir, 'certificate.pdf');
  const { evidence } = service((url) => url.endsWith('stateByRequestNo') ? Response.json({ errorCode: 0, data: { state: 1 } }) : validPdf ? new Response('%PDF-1.7\nsynthetic\n%%EOF', { headers: { 'content-type': 'application/pdf' } }) : Response.json({ errorCode: 3011 }));
  await evidence.login('synthetic-api-key', 'synthetic-api-secret');
  if (validPdf) {
    await evidence.certificate('request-1', output);
    assert.equal((await readFile(output)).subarray(0, 5).toString(), '%PDF-');
    await assert.rejects(evidence.certificate('request-1', output));
  } else {
    await assert.rejects(evidence.certificate('request-1', output));
    await assert.rejects(readFile(output));
  }
});
test('operation status refuses arbitrary files containing secrets', async (t) => {
  const dir = await temporary(t); const file = join(dir, 'not-journal.json'); await writeFile(file, '{"apiSecret":"CANARY"}');
  await assert.rejects(operationStatus(file));
});
