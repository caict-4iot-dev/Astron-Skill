import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import encryption from '@caict-bif/bif-encryption';
import { main } from '../dist/cli.js';
import { failure } from '../dist/core.js';

const key = encryption.getBidAndKeyPair();
const other = encryption.getBidAndKeyPair();
const credentials = { apiKey: 'synthetic-key', apiSecret: 'SECRET_CANARY' };
const node = {
  id: 'east', environment: 'testnet',
  config: {
    network: { family: 'astron-international', name: 'mock' },
    bop: { url: 'https://bop.invalid' },
    evidence: { url: 'https://proof.invalid', contract: { version: 'demo-20260908', confirmed: true, tokenHeader: 'accessToken', hash: 'sha256', fileNameMax: 40 } }
  },
  identities: [
    { id: 'dev', role: 'developer', credentialRef: 'east-project', publicKey: key.encPublicKey },
    { id: 'report', role: 'evidence', credentialRef: 'east-proof', bid: key.encAddress },
    { id: 'second', role: 'evidence', credentialRef: 'east-other', bid: key.encAddress },
    { id: 'reader', role: 'evidence', credentialRef: 'east-read' }
  ]
};
const book = { nodes: [node, {
  id: 'west', environment: 'mainnet', config: { network: { ...node.config.network, name: 'other' }, bop: { url: 'https://west.invalid' } },
  identities: [{ id: 'dev', role: 'developer', credentialRef: 'west-project', bid: other.encAddress }]
}] };

async function fixture(t, data = book) {
  const dir = await mkdtemp(join(tmpdir(), 'astron-profiles-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const config = join(dir, 'profiles.json');
  const file = join(dir, 'sample.txt');
  const input = join(dir, 'input.json');
  const planFile = join(dir, 'plan.json');
  await writeFile(config, JSON.stringify(data));
  await writeFile(file, 'synthetic');
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    calls.push(new URL(url));
    if (url.pathname.endsWith('/hello')) return Response.json({ network_id: '987', hash_type: 0 });
    if (url.pathname.endsWith('/getAccount')) return Response.json({ error_code: 0, result: { balance: '10000000', address: url.searchParams.get('address'), nonce: '0', auth_transfer: true, priv: { master_weight: 1, thresholds: { tx_threshold: 1 } } } });
    if (url.pathname.endsWith('/getLedger')) return Response.json({ error_code: 0, result: { header: { seq: '123' } } });
    if (url.pathname.endsWith('/testTransaction')) return Response.json({ error_code: 0, result: { txs: [{ gas: '644', actual_fee: '644' }] } });
    if (url.pathname.endsWith('/bid/auth')) return Response.json({ errorCode: 0, data: { accessToken: 'synthetic-session' } });
    if (url.pathname.endsWith('/getBalance') && options.headers.accessToken === 'synthetic-session') return Response.json({ errorCode: 0, data: { balance: 12 } });
    throw new Error('Unexpected request');
  });
  async function run(group, command, id, value, deployment = 'east', extra = []) {
    const args = [group, command, '--config', config, ...extra];
    if (deployment) args.push('--node', deployment);
    if (id) args.push('--identity', id);
    if (value) {
      await writeFile(input, JSON.stringify(value));
      args.push('--input', input);
      if (value.credentials) args.push('--allow-agent-secrets');
    }
    return main(args).catch(failure);
  }
  return { run, file, planFile, calls };
}

test('public example lists all roles offline; DID profiles enable remote CLI and reject unknown actions', async () => {
  const path = new URL('../references/profiles.example.json', import.meta.url);
  const args = ['--config', fileURLToPath(path)];
  const result = await main(['config', 'list', ...args]);
  assert.deepEqual(new Set(result.data.nodes.flatMap((n) => n.identities.map((i) => i.role))), new Set(['developer', 'evidence', 'issuer', 'holder', 'verifier']));
  assert.equal(result.data.networkConnected, false);
  const selected = await main(['config', 'check', ...args, '--node', 'demo-test', '--identity', 'issuer-a']);
  assert.equal(selected.data.remoteCliEnabled, true);
  assert.equal(selected.data.networkConnected, false);
  await assert.rejects(main(['did', 'issue', ...args, '--node', 'demo-test', '--identity', 'issuer-a']));
});

test('selection requires explicit scope; same alias switches to the selected network only', async (t) => {
  const { run, calls } = await fixture(t);
  const request = { credentials, credentialRef: 'east-project' };
  for (const [id, deployment, value, code] of [
    ['dev', '', request, 'NODE_REQUIRED'], ['', 'east', request, 'IDENTITY_REQUIRED'], ['report', 'west', request, 'IDENTITY_REQUIRED'],
    ['report', 'east', request, 'PROFILE_ROLE'], ['dev', 'west', request, 'CREDENTIAL_REF'], ['dev', 'east', { credentials }, 'CREDENTIAL_REF']
  ]) {
    const result = await run('bop', 'account', id, value, deployment);
    assert.equal(result.error.code, code);
    assert.ok(!JSON.stringify(result).includes(credentials.apiSecret));
  }
  assert.equal(calls.length, 0);
  for (const [deployment, hostname, bid] of [['east', 'bop.invalid', key.encAddress], ['west', 'west.invalid', other.encAddress]]) {
    const result = await run('bop', 'account', 'dev', { credentials, credentialRef: `${deployment}-project` }, deployment);
    assert.equal(result.status, 'ok');
    assert.equal(calls.at(-1).hostname, hostname);
    assert.equal(result.data.address, bid);
  }
  assert.equal((await run('config', 'check', 'dev')).data.identity.bid, key.encAddress);
  assert.equal((await run('config', 'check', '', undefined, '')).status, 'needs_input');
});

test('single configuration still works but cannot silently ignore profile selectors', async (t) => {
  const { run } = await fixture(t, node.config);
  assert.deepEqual((await run('config', 'check', '', undefined, '')).data, { valid: true, networkConnected: false });
  assert.equal((await run('config', 'check', 'dev')).status, 'failed');
  assert.equal((await run('offline', 'hash', 'dev')).status, 'failed');
});

test('a network without a platform names the platform choices, not an ID', async (t) => {
  const { run } = await fixture(t, { network: node.config.network });
  const result = await run('config', 'check', '', undefined, '');
  assert.equal(result.error.code, 'CONFIG');
  assert.match(result.error.message, /bop, evidence or did/u);
  assert.doesNotMatch(result.error.message, /chainId|network_id/iu);
});

test('missing profile fields identify the exact path; repeated selectors and JSON keys are ambiguous', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'astron-fields-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const config = join(dir, 'nodes.json');
  const args = ['config', 'check', '--config', config, '--node', 'east'];
  for (const [remove, path] of [
    [(n) => delete n.config.bop.url, 'nodes.0.config.bop.url'],
    [(n) => delete n.identities[0].credentialRef, 'nodes.0.identities.0.credentialRef'],
    [(n) => delete n.environment, 'nodes.0.environment']
  ]) {
    const data = structuredClone(book);
    remove(data.nodes[0]);
    await writeFile(config, JSON.stringify(data));
    const result = await main(args).catch(failure);
    assert.equal(result.status, 'needs_input');
    assert.ok(result.error.message.includes(path), result.error.message);
  }
  await writeFile(config, JSON.stringify(book));
  await assert.rejects(main([...args, '--node', 'west']), { code: 'CONFIG' });
  await writeFile(config, JSON.stringify(book).replace('"id":"east"', '"id":"west","id":"east"'));
  await assert.rejects(main(args), { code: 'CONFIG' });
});

test('invalid books reject ambiguous identities, wrong platform, secrets and BID/key mismatch without echo', async (t) => {
  const { run } = await fixture(t);
  for (const mutate of [
    (b) => b.nodes.push(b.nodes[0]), (b) => { b.nodes[0].identities[1].id = 'dev'; },
    (b) => { b.nodes[1].identities[0].credentialRef = 'east-project'; },
    (b) => { b.nodes[1].identities[0].role = 'evidence'; }, (b) => { b.nodes[0].identities[0].bid = other.encAddress; },
    (b) => { b.nodes[0].identities[0].bid = 'bad'; }, (b) => { b.nodes[0].identities[0].publicKey = 'bad'; },
    (b) => { b.nodes[0].identities[0].privateKey = credentials.apiSecret; }, (b) => { b.nodes[0].config.bop.apiSecret = credentials.apiSecret; },
    (b) => { b.nodes[0].identities[0].credentialRef = '../credentials.txt'; }, (b) => { b.nodes[0].config.bop.url = 'https://bad.invalid/?secret=SECRET_CANARY'; }
  ]) {
    const invalid = structuredClone(book);
    mutate(invalid);
    const { run: check } = await fixture(t, invalid);
    const result = await check('config', 'list', '', undefined, '');
    assert.equal(result.status, 'failed');
    assert.ok(!JSON.stringify(result).includes(credentials.apiSecret));
  }
  const listed = await run('config', 'list', '', undefined, '');
  assert.ok(!JSON.stringify(listed).includes('east-project'));
  assert.ok(!JSON.stringify(listed).includes(key.encPublicKey));
});

test('evidence reader needs no BID; preparation requests it and binds identity before login', async (t) => {
  const { run, calls, file, planFile } = await fixture(t);
  const missing = await run('evidence', 'prepare', 'reader', { file });
  assert.equal(missing.status, 'needs_input');
  assert.match(missing.error.message, /bid/iu);
  assert.equal((await run('evidence', 'prepare', 'report', { file, address: other.encAddress })).error.code, 'IDENTITY_MISMATCH');
  const prepared = await run('evidence', 'prepare', 'report', { file }, 'east', ['--output', planFile]);
  assert.equal(prepared.status, 'needs_confirmation');
  assert.equal(prepared.data.address, key.encAddress);
  assert.ok(!(await readFile(planFile, 'utf8')).includes('east-proof'));
  const request = { file, planFile, credentials, credentialRef: 'east-other', confirmation: { confirmed: true, planDigest: prepared.data.confirmationDigest } };
  assert.equal((await run('evidence', 'execute', 'second', request)).error.code, 'CONFIRMATION_MISMATCH');
  assert.equal(calls.length, 0);
  const result = await run('evidence', 'read', 'reader', { route: 'balance', credentials, credentialRef: 'east-read' });
  assert.equal(result.status, 'ok');
  assert.equal(calls.length, 2);
});

test('developer binds master key, source and plan before signing or sending', async (t) => {
  const { run, planFile, calls } = await fixture(t);
  const transaction = { nonce: '1', feeLimitUnits: '1000000', gasPriceUnits: '100', ceilLedgerSeq: '999', domainId: '0', operations: [{ kind: 'transfer', destAddress: other.encAddress, amountUnits: '1' }] };
  const request = { transaction, credentials, credentialRef: 'east-project' };
  assert.equal((await run('bop', 'prepare', 'dev', { ...request, publicKey: other.encPublicKey })).error.code, 'IDENTITY_MISMATCH');
  assert.equal((await run('bop', 'prepare', 'dev', { ...request, transaction: { ...transaction, sourceAddress: other.encAddress } })).error.code, 'IDENTITY_MISMATCH');
  assert.equal((await run('bop', 'prepare', 'dev', { ...request, credentialRef: 'west-project' }, 'west')).status, 'needs_input');
  assert.equal(calls.length, 0);
  const result = await run('bop', 'prepare', 'dev', request, 'east', ['--output', planFile]);
  assert.equal(result.status, 'needs_confirmation');
  assert.equal(result.data.publicKey, key.encPublicKey);
  assert.equal(result.data.transaction.sourceAddress, key.encAddress);
  assert.equal(result.data.transaction.chainId, '0');
  const plan = JSON.parse(await readFile(planFile, 'utf8'));
  plan.publicKey = other.encPublicKey;
  await writeFile(planFile, JSON.stringify(plan));
  calls.length = 0;
  const executed = await run('bop', 'execute', 'dev', { credentials, credentialRef: 'east-project', planFile, password: 'synthetic', confirmation: { confirmed: true, planDigest: result.data.confirmationDigest } });
  assert.equal(executed.error.code, 'IDENTITY_MISMATCH');
  assert.equal(calls.length, 0);
});
