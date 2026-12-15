import test from 'node:test';
import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import encryption from '@caict-bif/bif-encryption';
import { configSchema } from '../dist/config.js';
import { Evidence, prepareEvidence, localOperationStatus } from '../dist/evidence.js';
import { Http } from '../dist/http.js';
import { localStateFixture } from './local-state-fixture.mjs';

const config = { network: { family: 'astron-international', name: 'synthetic-evidence' }, evidence: { url: 'https://mock.invalid', contract: { version: 'demo-20260908', confirmed: true, tokenHeader: 'accessToken', hash: 'sha256', fileNameMax: 40 } } };

test('standalone and combined deployments require a platform, not a chain ID', () => {
  assert.equal(configSchema.safeParse(config).success, true);
  assert.equal(configSchema.safeParse({ network: config.network }).success, false);
  assert.equal(configSchema.safeParse({ ...config, bop: { url: 'https://mock.invalid' } }).success, true);
  assert.equal(configSchema.safeParse({ ...config, network: { ...config.network, expectedChainId: '' } }).success, false);
  assert.equal(configSchema.safeParse({ ...config, did: { platformUrl: 'https://mock.invalid', credentialUrl: 'https://mock.invalid', revocationUrl: 'https://mock.invalid', routeMode: 'standard' } }).success, true);
});

test('trial profiles require explicit conservative opt-in', () => {
  const trial = structuredClone(config);
  trial.evidence.contract.confirmed = false;
  assert.equal(configSchema.safeParse(trial).success, false);
  trial.evidence.contract.trial = true;
  assert.equal(configSchema.safeParse(trial).success, true);
  const evidence = new Evidence(trial);
  const plan = { version: 1, operationId: '12345678-1234-4234-8234-123456789abc', network: trial.network.name, endpoint: trial.evidence.url, contract: trial.evidence.contract, fileHash: 'a'.repeat(64), fileName: 'trial.txt', address: encryption.getBidAndKeyPair().encAddress };
  assert.equal(typeof evidence.confirmationDigest(plan), 'string');
  assert.throws(() => new Evidence(config).confirmationDigest(plan), { code: 'PLAN' });
  assert.throws(() => evidence.confirmationDigest({ ...plan, contract: { ...plan.contract, trial: undefined } }));
  trial.evidence.contract.fileNameMax = 80;
  assert.equal(configSchema.safeParse(trial).success, false);
});

test('evidence without chain ID retains checked journaling, binding and no replay', async (t) => {
  const root = await localStateFixture(t);
  const file = join(root, 'sample.txt');
  await writeFile(file, 'synthetic evidence');
  const address = encryption.getBidAndKeyPair().encAddress;
  const plan = await prepareEvidence(configSchema.parse(config), file, address);
  let submissions = 0;
  const evidence = new Evidence(config, new Http(async (url, options) => {
    if (String(url).endsWith('/bid/auth')) return Response.json({ errorCode: 0, data: { accessToken: 'synthetic-token' } });
    assert.equal(options.headers.accessToken, 'synthetic-token');
    if (String(url).endsWith('/stateByRequestNo')) return Response.json({ errorCode: 0, data: { state: 1 } });
    submissions++;
    assert.equal((await localOperationStatus(plan.operationId)).status, 'indeterminate');
    return Response.json({ errorCode: 0, data: { requestNo: 'synthetic-request' } });
  }));
  assert.equal('chainId' in JSON.parse(JSON.stringify(plan)), false);
  assert.throws(() => evidence.confirmationDigest({ ...plan, chainId: 'invented' }), { code: 'PLAN' });
  assert.throws(() => evidence.confirmationDigest({ ...plan, endpoint: 'https://other.invalid' }), { code: 'PLAN' });
  assert.throws(() => evidence.confirmationDigest({ ...plan, network: 'other' }), { code: 'PLAN' });
  await evidence.login('synthetic-key', 'synthetic-secret');
  assert.equal((await evidence.executeFileLocal(plan, file, async () => true)).status, 'pending');
  assert.equal((await evidence.statusLocal(plan.operationId)).status, 'ok');
  await assert.rejects(evidence.executeFileLocal(plan, file, async () => true), { code: 'JOURNAL' });
  assert.equal(submissions, 1);
  evidence.clearSession();
});
