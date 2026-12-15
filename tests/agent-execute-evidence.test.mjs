import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import encryption from '@caict-bif/bif-encryption';
import { main } from '../dist/cli.js';
import { localStateFixture } from './local-state-fixture.mjs';
import { localOperationStatus } from '../dist/evidence.js';

const key = encryption.privateKeyManagerByKey(encryption.getEncPrivateKeyByRaw(Array(32).fill(31), encryption.CRYPTO_ED25519));
const config = { network: { family: 'astron-international', name: 'mock', expectedChainId: '987' }, evidence: { url: 'https://mock.invalid/gateway', contract: { version: 'demo-20260908', confirmed: true, tokenHeader: 'accessToken', hash: 'sha256', fileNameMax: 40 } } };
for (const scenario of ['accepted', 'profile', 'timeout', '401', 'missing-confirmation', 'string-confirmation', 'changed-plan', 'changed-file', 'extra-secret', 'changed-endpoint', 'changed-chain', 'changed-network', 'changed-profile']) test(`evidence execute CLI ${scenario}`, async (t) => {
  const root = await localStateFixture(t);
  const input = join(root, 'input.json');
  const configuration = join(root, 'config.json');
  const file = join(root, 'data.txt');
  const planFile = join(root, 'plan.json');
  const profile = scenario === 'profile';
  const identity = { id: 'report', role: 'evidence', bid: key.encAddress, credentialRef: 'proof' };
  const auth = { credentials: { apiKey: 'synthetic-key', apiSecret: 'synthetic-secret' }, ...(profile && { credentialRef: 'proof' }) };
  await writeFile(configuration, JSON.stringify(profile ? { nodes: [{ id: 'east', environment: 'testnet', config, identities: [identity] }] } : config));
  await writeFile(file, 'synthetic evidence');
  await writeFile(input, JSON.stringify({ file, address: key.encAddress }));
  const args = ['--input', input, '--config', configuration];
  if (profile) args.push('--node', 'east', '--identity', 'report');
  const prepared = await main(['evidence', 'prepare', ...args, '--output', planFile]);
  const { confirmationDigest, ...plan } = prepared.data;
  const request = { ...auth, planFile, file, confirmation: { confirmed: true, planDigest: confirmationDigest } };
  if (scenario === 'missing-confirmation') delete request.confirmation;
  if (scenario === 'string-confirmation') request.confirmation.confirmed = 'true';
  if (scenario === 'extra-secret') request.token = 'synthetic-token';
  if (scenario === 'changed-plan') { plan.fileName = 'other.txt'; await writeFile(planFile, JSON.stringify(plan)); }
  if (scenario === 'changed-file') await writeFile(file, 'changed evidence');
  const changedConfig = structuredClone(config);
  if (scenario === 'changed-endpoint') changedConfig.evidence.url = 'https://other.invalid/gateway';
  if (scenario === 'changed-chain') changedConfig.network.expectedChainId = '988';
  if (scenario === 'changed-network') changedConfig.network.name = 'other';
  if (scenario === 'changed-profile') changedConfig.evidence.contract.fileNameMax = 80;
  if (!profile) await writeFile(configuration, JSON.stringify(changedConfig));
  await writeFile(input, JSON.stringify(request));
  const calls = [];
  const original = globalThis.fetch;
  t.after(() => { globalThis.fetch = original; });
  globalThis.fetch = async (url, options) => {
    const path = new URL(url).pathname;
    calls.push(path);
    if (path.endsWith('/bid/auth')) return Response.json({ errorCode: 0, data: { accessToken: 'synthetic-token' } });
    if (path.endsWith('/stateByRequestNo')) {
      assert.equal(JSON.parse(options.body).requestNo, 'synthetic-request');
      return Response.json({ errorCode: 0, data: { state: 1 } });
    }
    assert.ok(path.endsWith('/fileRecord'));
    assert.equal(JSON.parse(options.body).fileHash, plan.fileHash);
    assert.ok(!options.body.includes(file));
    if (scenario === 'timeout') throw new Error('synthetic-secret');
    if (scenario === '401') return new Response('', { status: 401 });
    return Response.json({ errorCode: 0, data: { requestNo: 'synthetic-request' } });
  };
  await assert.rejects(main(['evidence', 'execute', ...args]), { code: 'AGENT_SECRET_CONSENT' });
  const result = await main(['evidence', 'execute', ...args, '--allow-agent-secrets']);
  const accepted = scenario === 'accepted' || profile;
  const submitted = accepted || ['timeout', '401'].includes(scenario);
  assert.equal(result.status, accepted ? 'pending' : submitted ? 'indeterminate' : 'failed');
  assert.equal(calls.filter((path) => path.endsWith('/fileRecord')).length, submitted ? 1 : 0);
  assert.ok(!JSON.stringify(result).includes('synthetic-secret'));
  assert.ok(!JSON.stringify(result).includes('synthetic-token'));
  if (!submitted && scenario !== 'changed-file') assert.equal(calls.length, 0);
  if (['changed-endpoint', 'changed-chain', 'changed-network', 'changed-profile'].includes(scenario)) assert.equal(result.error.code, 'PLAN');
  if (submitted) {
    const before = await localOperationStatus(plan.operationId);
    assert.equal(before.status, result.status);
    const replay = await main(['evidence', 'execute', ...args, '--allow-agent-secrets']);
    assert.equal(replay.error.code, 'JOURNAL');
    assert.equal(calls.filter((path) => path.endsWith('/fileRecord')).length, 1);
    assert.deepEqual(await localOperationStatus(plan.operationId), before);
    assert.equal(JSON.parse(await readFile(planFile, 'utf8')).fileHash, plan.fileHash);
    if (accepted) {
      await writeFile(input, JSON.stringify({ ...auth, route: 'local-status', params: { operationId: plan.operationId } }));
      const final = await main(['evidence', 'read', ...args, '--allow-agent-secrets']);
      assert.equal(final.status, 'ok');
      assert.deepEqual(await localOperationStatus(plan.operationId), before);
      assert.equal(calls.filter((path) => path.endsWith('/fileRecord')).length, 1);
    }
  }
});
