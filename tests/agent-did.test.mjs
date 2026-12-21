import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import encryption from '@caict-bif/bif-encryption';
import { main } from '../dist/cli.js';
import { stringify } from '../dist/core.js';
import { importKeystore } from '../dist/keystore.js';
import { KeystoreFiles } from '../dist/keystore-files.js';
import { publicIdentity } from '../dist/offline.js';
import { BID_CONTRACT_ADDRESSES } from '../dist/did-verify.js';
import { localStateFixture } from './local-state-fixture.mjs';

const holderKey = encryption.privateKeyManagerByKey(encryption.getEncPrivateKeyByRaw(Array(32).fill(31), encryption.CRYPTO_ED25519));
const issuerKey = encryption.privateKeyManagerByKey(encryption.getEncPrivateKeyByRaw(Array(32).fill(32), encryption.CRYPTO_ED25519));
const holderId = publicIdentity(holderKey.encPublicKey);
const issuerId = publicIdentity(issuerKey.encPublicKey);

const PASSWORD = 'DID_SYNTHETIC_PASSWORD_1234';
const BOP_SECRET = 'SYNTHETIC_DID_BOP_SECRET_9876';
const SESSION_TOKEN = 'SYNTHETIC_DID_SESSION_TOKEN_5555';
const PORTAL_TOKEN = 'SYNTHETIC_OMP_PORTAL_TOKEN_7777';

function b64u(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

function signJws(header, payload, privateKey) {
  const h = b64u(header);
  const p = b64u(payload);
  const messageHex = Buffer.from(`${h}.${p}`, 'utf8').toString('hex');
  const sigHex = encryption.sign(messageHex, privateKey);
  return `${h}.${p}.${Buffer.from(sigHex, 'hex').toString('base64url')}`;
}

function makeConfig(routeMode = 'standard') {
  return {
    network: { family: 'astron-international', name: 'mock-international' },
    bop: { url: 'https://bop.mock.invalid/gateway' },
    did: {
      platformUrl: 'https://platform.mock.invalid',
      credentialUrl: 'https://credential.mock.invalid',
      revocationUrl: 'https://revocation.mock.invalid',
      routeMode
    }
  };
}

function makeProfileBook() {
  return {
    nodes: [
      {
        id: 'mock-test',
        environment: 'testnet',
        config: makeConfig('standard'),
        identities: [
          { id: 'holder-1', role: 'holder', publicKey: holderId.publicKey, bid: holderId.address },
          { id: 'issuer-1', role: 'issuer', publicKey: issuerId.publicKey, bid: issuerId.address },
          { id: 'verifier-1', role: 'verifier' }
        ]
      }
    ]
  };
}

async function seedKeystores() {
  const store = new KeystoreFiles();
  const holder = importKeystore(holderKey.encPrivateKey, PASSWORD);
  const issuer = importKeystore(issuerKey.encPrivateKey, PASSWORD);
  await store.save(holder.keystore, holder.identity.publicKey);
  await store.save(issuer.keystore, issuer.identity.publicKey);
}

function installDidMock(t, handlers = {}) {
  const original = globalThis.fetch;
  t.after(() => { globalThis.fetch = original; });
  const calls = [];
  globalThis.fetch = async (url, options = {}) => {
    const parsed = new URL(String(url));
    const path = parsed.pathname.replace(/^\/+/u, '');
    const body = typeof options.body === 'string' && options.body.length > 0 ? JSON.parse(options.body) : undefined;
    calls.push({ url: String(url), path, method: options.method ?? 'GET', headers: options.headers ?? {}, body });
    if (handlers[path]) {
      const result = await handlers[path]({ url: parsed, path, options, body });
      return result instanceof Response ? result : Response.json(result);
    }
    if (path === 'server/bid/auth/random') {
      return Response.json({ errorCode: 0, data: { randomStr: 'a1b2c3d4e5f60708' } });
    }
    if (path === 'server/bid/auth') {
      return Response.json({ errorCode: 0, data: { accessToken: SESSION_TOKEN } });
    }
    if (path === 'api/omp/sp/user/login') {
      return Response.json({ errorCode: 0, data: { accessToken: PORTAL_TOKEN } });
    }
    assert.fail(`Unexpected fetch path: ${path} (${url})`);
  };
  return calls;
}

test('did read supports standard and issuer-portal routes, enforces consent and redacts secrets', async (t) => {
  const root = await localStateFixture(t);
  await seedKeystores();

  const stdConfigPath = join(root, 'std.json');
  const portalConfigPath = join(root, 'portal.json');
  await writeFile(stdConfigPath, stringify(makeConfig('standard')));
  await writeFile(portalConfigPath, stringify(makeConfig('issuer-portal')));

  const holderInput = join(root, 'holder-read.json');
  await writeFile(holderInput, stringify({
    query: 'holder-recommended',
    publicKey: holderId.publicKey,
    password: PASSWORD,
    pageStart: 1,
    pageSize: 10
  }));

  await assert.rejects(
    main(['did', 'read', '--config', stdConfigPath, '--input', holderInput]),
    { code: 'AGENT_SECRET_CONSENT' }
  );

  const calls = installDidMock(t, {
    'server/credential/recommend/list': ({ body }) => {
      assert.equal(body.type, '2');
      return { errorCode: 0, data: { page: { pageStart: 1, pageSize: 10, pageTotal: 1 }, dataList: [{ templateId: 'tpl-1', echo: PASSWORD }] } };
    },
    'api/omp/credential/category/list': ({ options }) => {
      const headers = new Headers(options.headers);
      assert.equal(headers.get('accessToken'), PORTAL_TOKEN);
      return { errorCode: 0, data: { list: [{ issuCategoId: 'cat-1', issuCategoName: 'General', leak: PORTAL_TOKEN }] } };
    }
  });

  const holderRes = await main(['did', 'read', '--config', stdConfigPath, '--input', holderInput, '--allow-agent-secrets']);
  assert.equal(holderRes.status, 'ok');
  assert.equal(holderRes.data.query, 'holder-recommended');
  assert.ok(!JSON.stringify(holderRes).includes(PASSWORD));
  assert.ok(!JSON.stringify(holderRes).includes(SESSION_TOKEN));

  const portalInput = join(root, 'portal-read.json');
  await writeFile(portalInput, stringify({
    query: 'issuer-categories',
    publicKey: issuerId.publicKey,
    password: PASSWORD
  }));

  const portalRes = await main(['did', 'read', '--config', portalConfigPath, '--input', portalInput, '--allow-agent-secrets']);
  assert.equal(portalRes.status, 'ok');
  assert.equal(portalRes.data.query, 'issuer-categories');
  assert.equal(portalRes.data.bid, issuerId.address);
  assert.ok(calls.some((c) => c.path === 'api/omp/sp/user/login'));
  assert.ok(calls.some((c) => c.path === 'api/omp/credential/category/list'));
  assert.ok(!JSON.stringify(portalRes).includes(PASSWORD));
  assert.ok(!JSON.stringify(portalRes).includes(PORTAL_TOKEN));
});

test('did prepare, execute and local-status cover all 5 write actions with confirmation and replay protection', async (t) => {
  const root = await localStateFixture(t);
  await seedKeystores();

  const configPath = join(root, 'did-config.json');
  await writeFile(configPath, stringify(makeConfig('standard')));

  const issueHeader = b64u({ alg: 'ED25519', typ: 'JWT' });
  const issuePayload = b64u({
    '@context': ['https://www.w3.org/2018/credentials/v1'],
    id: 'did:bid:cred:001',
    type: ['VerifiableCredential'],
    issuer: issuerId.address,
    issuanceDate: '2026-01-01T00:00:00Z',
    credentialSubject: { id: holderId.address, name: 'Alice' }
  });
  const issueSigningInputHex = Buffer.from(`${issueHeader}.${issuePayload}`, 'utf8').toString('hex');

  const calls = installDidMock(t, {
    'server/credential/assert': () => ({ errorCode: 0, data: {} }),
    'server/credential/apply': () => ({ errorCode: 0, data: { applyNo: 'APPLY-001' } }),
    'server/vc/create/template/blob': () => ({ errorCode: 0, data: { blobId: 'tpl-blob-1', blob: 'deadbeef' } }),
    'server/vc/create/template/submit': () => ({ errorCode: 0, data: { templateBid: 'did:bid:tpl:001' } }),
    'server/vc/issue/audit/blob': () => ({ errorCode: 0, data: { payloadId: 'pay-1', payload: issueSigningInputHex, bcTxBlob: 'cafebabe' } }),
    'server/vc/issue/audit/submit': () => ({ errorCode: 0, data: { credentialId: 'did:bid:cred:001', txHash: '0xabc' } }),
    'server/vc/audit/disApprove': () => ({ errorCode: 0, data: {} }),
    'server/vc/revocation/blob': () => ({ errorCode: 0, data: { blobId: 'rev-blob-1', blob: 'feedface' } }),
    'server/vc/revocation/submit': () => ({ errorCode: 0, data: {} })
  });

  const actions = [
    {
      name: 'holder-apply',
      publicKey: holderId.publicKey,
      body: { action: 'holder-apply', templateId: 'tpl-1', subject: { name: 'Alice' } },
      expectedStatus: 'pending'
    },
    {
      name: 'issuer-create-template',
      publicKey: issuerId.publicKey,
      body: {
        action: 'issuer-create-template',
        name: 'MemberCard',
        industryId: 'ind-1',
        categoryId: 'cat-1',
        version: '1.0',
        data: '{"type":"object"}',
        userType: 1
      },
      expectedStatus: 'pending'
    },
    {
      name: 'issuer-issue',
      publicKey: issuerId.publicKey,
      body: { action: 'issuer-issue', applyNo: 'APPLY-001', status: 2 },
      expectedStatus: 'pending'
    },
    {
      name: 'issuer-reject',
      publicKey: issuerId.publicKey,
      body: { action: 'issuer-reject', applyNo: 'APPLY-002', reason: 'Incomplete' },
      expectedStatus: 'indeterminate'
    },
    {
      name: 'issuer-revoke',
      publicKey: issuerId.publicKey,
      body: { action: 'issuer-revoke', credentialBid: 'did:bid:cred:001', remark: 'Compromised' },
      expectedStatus: 'indeterminate'
    }
  ];

  let firstPlanFile;
  let firstDigest;
  let firstOperationId;

  for (const item of actions) {
    const prepInput = join(root, `prep-${item.name}.json`);
    const planFile = join(root, `plan-${item.name}.json`);
    await writeFile(prepInput, stringify({ publicKey: item.publicKey, ...item.body }));

    const callsBeforePrep = calls.length;
    const prep = await main(['did', 'prepare', '--config', configPath, '--input', prepInput, '--output', planFile]);
    assert.equal(prep.status, 'needs_confirmation');
    assert.equal(calls.length, callsBeforePrep, 'did prepare must not make network calls');
    const digest = prep.data.confirmationDigest;
    assert.match(digest, /^[a-f0-9]{64}$/u);

    if (!firstPlanFile) {
      firstPlanFile = planFile;
      firstDigest = digest;
      firstOperationId = prep.operationId;

      // Tampered digest must fail before network
      const badExecInput = join(root, 'bad-exec.json');
      await writeFile(badExecInput, stringify({
        planFile,
        password: PASSWORD,
        confirmation: { confirmed: true, planDigest: '0'.repeat(64) }
      }));
      const badExec = await main(['did', 'execute', '--config', configPath, '--input', badExecInput, '--allow-agent-secrets']);
      assert.equal(badExec.status, 'failed');
      assert.equal(badExec.error.code, 'CONFIRMATION_MISMATCH');
      assert.equal(calls.length, callsBeforePrep);
    }

    const execInput = join(root, `exec-${item.name}.json`);
    await writeFile(execInput, stringify({
      planFile,
      password: PASSWORD,
      confirmation: { confirmed: true, planDigest: digest }
    }));
    const execRes = await main(['did', 'execute', '--config', configPath, '--input', execInput, '--allow-agent-secrets']);
    assert.equal(execRes.status, item.expectedStatus, `${item.name} unexpected status: ${JSON.stringify(execRes)}`);
    assert.ok(!JSON.stringify(execRes).includes(PASSWORD));
    assert.ok(!JSON.stringify(execRes).includes(SESSION_TOKEN));
  }

  // Replaying the same operationId must be rejected by local exclusive journal
  const replayInput = join(root, 'replay-exec.json');
  await writeFile(replayInput, stringify({
    planFile: firstPlanFile,
    password: PASSWORD,
    confirmation: { confirmed: true, planDigest: firstDigest }
  }));
  const replayRes = await main(['did', 'execute', '--config', configPath, '--input', replayInput, '--allow-agent-secrets']);
  assert.equal(replayRes.status, 'failed');
  assert.equal(replayRes.error.code, 'DID_DUPLICATE_OPERATION');

  // did local-status reads the persisted local operation record offline
  const statusInput = join(root, 'local-status.json');
  await writeFile(statusInput, stringify({ operationId: firstOperationId }));
  const localStatus = await main(['did', 'local-status', '--input', statusInput]);
  assert.equal(localStatus.status, 'ok');
  assert.equal(localStatus.data.operationId, firstOperationId);
  assert.equal(localStatus.data.action, 'holder-apply');
});

test('did verify, verify-presentation and verify-disclosure handle valid, BOP-backed and tampered inputs', async (t) => {
  const root = await localStateFixture(t);
  const configPath = join(root, 'verify-config.json');
  await writeFile(configPath, stringify(makeConfig('standard')));

  const vcPayload = {
    '@context': ['https://www.w3.org/2018/credentials/v1'],
    id: 'did:bid:cred:verify-1',
    type: ['VerifiableCredential', 'MembershipCredential'],
    issuer: issuerId.address,
    issuanceDate: '2026-01-01T00:00:00Z',
    expirationDate: '2027-01-01T00:00:00Z',
    credentialSubject: { id: holderId.address, role: 'member' }
  };
  const vcJws = signJws({ alg: 'ED25519', typ: 'JWT' }, vcPayload, issuerKey.encPrivateKey);
  const vcFile = join(root, 'vc.jws');
  await writeFile(vcFile, vcJws);

  // Full verification with BOP (DDO + IAM + TDS) and revocation service
  installDidMock(t, {
    'gateway/base/bop-key-1/callContract': () => ({
      error_code: 0,
      result: {
        query_rets: [
          {
            result: {
              value: JSON.stringify({
                id: issuerId.address,
                publicKey: [{ id: `${issuerId.address}#key-1`, type: 'ED25519', controller: issuerId.address, publicKeyHex: issuerId.rawPublicKey }],
                authentication: [`${issuerId.address}#key-1`]
              })
            }
          }
        ]
      }
    }),
    'gateway/base/bop-key-1/getAccountMetaData': ({ url }) => {
      const address = url.searchParams.get('address');
      const key = url.searchParams.get('key');
      if (address === BID_CONTRACT_ADDRESSES.TDS && key === `issuer_${issuerId.address}`) {
        return { error_code: 0, result: { [key]: { key, value: JSON.stringify({ status: 'active' }), version: 1 } } };
      }
      return { error_code: 0, result: { metadatas: [] } };
    },
    'api/cred/vc/revoked/did%3Abid%3Acred%3Averify-1': () => ({
      errorCode: 0,
      data: { revoked: false }
    })
  });

  const verifyWithBopInput = join(root, 'verify-bop.json');
  await writeFile(verifyWithBopInput, stringify({
    file: vcFile,
    credentials: { apiKey: 'bop-key-1', apiSecret: BOP_SECRET },
    now: '2026-06-01T00:00:00Z'
  }));

  // Credentials without --allow-agent-secrets must be rejected
  await assert.rejects(
    main(['did', 'verify', '--config', configPath, '--input', verifyWithBopInput]),
    { code: 'SECRET_INPUT' }
  );

  const verifyOk = await main(['did', 'verify', '--config', configPath, '--input', verifyWithBopInput, '--allow-agent-secrets']);
  assert.equal(verifyOk.status, 'ok');
  assert.equal(verifyOk.data.verified, true);
  assert.ok(!JSON.stringify(verifyOk).includes(BOP_SECRET));

  // Offline verify without revocation/trust fails closed (never false valid)
  const verifyOfflineInput = join(root, 'verify-offline.json');
  await writeFile(verifyOfflineInput, stringify({
    file: vcFile,
    issuerPublicKeys: [issuerId.publicKey],
    now: '2026-06-01T00:00:00Z'
  }));
  const verifyOffline = await main(['did', 'verify', '--input', verifyOfflineInput]);
  assert.equal(verifyOffline.status, 'failed');
  assert.equal(verifyOffline.data.verified, false);
  assert.equal(verifyOffline.data.checks.issuerSignature, 'passed');
  assert.equal(verifyOffline.data.checks.revocation, 'failed');

  // Holder presentation verification (valid + replay + wrong challenge)
  const vpPayload = {
    type: 'AstronHolderPresentation',
    holder: holderId.address,
    challenge: 'chal-999',
    nonce: 'nonce-agent-did-001',
    domain: 'verifier.mock.invalid',
    issuedAt: '2026-06-01T00:00:00Z',
    expiresAt: '2026-06-01T00:05:00Z',
    credentialIds: ['did:bid:cred:verify-1']
  };
  const vpJws = signJws({ alg: 'ED25519', typ: 'JWT' }, vpPayload, holderKey.encPrivateKey);
  const vpInput = join(root, 'vp.json');
  await writeFile(vpInput, stringify({
    presentation: vpJws,
    expectedChallenge: 'chal-999',
    expectedDomain: 'verifier.mock.invalid',
    holderPublicKey: holderId.publicKey,
    expectedCredentialIds: ['did:bid:cred:verify-1'],
    now: '2026-06-01T00:01:00Z'
  }));
  const vpOk = await main(['did', 'verify-presentation', '--input', vpInput]);
  assert.equal(vpOk.status, 'ok');
  assert.equal(vpOk.data.verified, true);
  assert.equal(vpOk.data.checks.antiReplay, 'passed');

  // Replaying the same presentation nonce must be blocked
  const vpReplay = await main(['did', 'verify-presentation', '--input', vpInput]);
  assert.equal(vpReplay.status, 'failed');
  assert.equal(vpReplay.error.code, 'VP_REPLAY');

  const vpBadInput = join(root, 'vp-bad.json');
  await writeFile(vpBadInput, stringify({
    presentation: vpJws,
    expectedChallenge: 'wrong-challenge',
    expectedDomain: 'verifier.mock.invalid',
    holderPublicKey: holderId.publicKey,
    now: '2026-06-01T00:01:00Z'
  }));
  const vpBad = await main(['did', 'verify-presentation', '--input', vpBadInput]);
  assert.equal(vpBad.status, 'failed');
  assert.equal(vpBad.data.verified, false);
  assert.equal(vpBad.data.checks.challenge, 'failed');

  // Selective disclosure verification (valid + tampered value)
  const salt = 'salt-123';
  const nameHash = createHash('sha256').update('Alice' + salt, 'utf8').digest('hex');
  const hashOnlyPayload = {
    '@context': ['https://www.w3.org/2018/credentials/v1'],
    id: 'did:bid:cred:sd-1',
    type: ['VerifiableCredential'],
    issuer: issuerId.address,
    issuanceDate: '2026-01-01T00:00:00Z',
    parseType: 'sel-disclose-ED25519',
    credentialSubject: { id: holderId.address, name: { hash: nameHash } }
  };
  const sdHeader = Buffer.from(canonicalJson({ alg: 'ED25519' }), 'utf8').toString('base64url');
  const sdHashOnlyPart = Buffer.from(canonicalJson(hashOnlyPayload), 'utf8').toString('base64url');
  const sdSigHex = encryption.sign(Buffer.from(`${sdHeader}.${sdHashOnlyPart}`, 'utf8').toString('hex'), issuerKey.encPrivateKey);
  const sdSigPart = Buffer.from(sdSigHex, 'hex').toString('base64url');
  const disclosedPayload = {
    ...hashOnlyPayload,
    credentialSubject: { id: holderId.address, name: { value: 'Alice', salt, hash: nameHash } }
  };
  const sdJws = `${sdHeader}.${Buffer.from(canonicalJson(disclosedPayload), 'utf8').toString('base64url')}.${sdSigPart}`;
  const sdInput = join(root, 'sd.json');
  await writeFile(sdInput, stringify({ credential: sdJws, issuerPublicKey: issuerId.publicKey }));
  const sdOk = await main(['did', 'verify-disclosure', '--input', sdInput]);
  assert.equal(sdOk.status, 'ok');
  assert.equal(sdOk.data.verified, true);

  const sdTampered = `${sdHeader}.${Buffer.from(canonicalJson({ ...hashOnlyPayload, credentialSubject: { id: holderId.address, name: { value: 'Bob', salt, hash: nameHash } } }), 'utf8').toString('base64url')}.${sdSigPart}`;
  const sdBadInput = join(root, 'sd-bad.json');
  await writeFile(sdBadInput, stringify({ credential: sdTampered, issuerPublicKey: issuerId.publicKey }));
  const sdBad = await main(['did', 'verify-disclosure', '--input', sdBadInput]);
  assert.equal(sdBad.status, 'failed');
  assert.equal(sdBad.data.verified, false);
});

test('multi-node DID profiles enforce holder, issuer and verifier role isolation and identity binding', async (t) => {
  const root = await localStateFixture(t);
  const bookPath = join(root, 'profiles.json');
  await writeFile(bookPath, stringify(makeProfileBook()));

  // Holder identity cannot prepare issuer-issue
  const issuerPrepInput = join(root, 'issuer-prep.json');
  await writeFile(issuerPrepInput, stringify({
    action: 'issuer-issue',
    applyNo: 'APPLY-1',
    status: 2
  }));
  await assert.rejects(
    main(['did', 'prepare', '--config', bookPath, '--node', 'mock-test', '--identity', 'holder-1', '--input', issuerPrepInput]),
    { code: 'PROFILE_ROLE' }
  );

  // Issuer identity auto-fills publicKey on prepare, and rejects mismatched publicKey
  const issuerPrepOk = await main(['did', 'prepare', '--config', bookPath, '--node', 'mock-test', '--identity', 'issuer-1', '--input', issuerPrepInput]);
  assert.equal(issuerPrepOk.status, 'needs_confirmation');
  assert.equal(issuerPrepOk.data.publicKey, issuerId.publicKey);
  assert.equal(issuerPrepOk.data.address, issuerId.address);

  const mismatchInput = join(root, 'mismatch-prep.json');
  await writeFile(mismatchInput, stringify({
    publicKey: holderId.publicKey,
    action: 'issuer-issue',
    applyNo: 'APPLY-1',
    status: 2
  }));
  await assert.rejects(
    main(['did', 'prepare', '--config', bookPath, '--node', 'mock-test', '--identity', 'issuer-1', '--input', mismatchInput]),
    { code: 'IDENTITY_MISMATCH' }
  );

  // Verifier identity cannot run did prepare or did read
  await assert.rejects(
    main(['did', 'prepare', '--config', bookPath, '--node', 'mock-test', '--identity', 'verifier-1', '--input', issuerPrepInput]),
    { code: 'PROFILE_ROLE' }
  );

  // Holder identity cannot run did verify
  const vcJws = signJws({ alg: 'ED25519', typ: 'JWT' }, {
    '@context': ['https://www.w3.org/2018/credentials/v1'],
    id: 'did:bid:cred:role-1',
    type: ['VerifiableCredential'],
    issuer: issuerId.address,
    issuanceDate: '2026-01-01T00:00:00Z',
    credentialSubject: { id: holderId.address }
  }, issuerKey.encPrivateKey);
  const verifyInput = join(root, 'verify-role.json');
  await writeFile(verifyInput, stringify({ credential: vcJws, issuerPublicKeys: [issuerId.publicKey] }));
  await assert.rejects(
    main(['did', 'verify', '--config', bookPath, '--node', 'mock-test', '--identity', 'holder-1', '--input', verifyInput]),
    { code: 'PROFILE_ROLE' }
  );

  // Verifier identity can run did verify with --config
  installDidMock(t, {
    'api/cred/vc/revoked/did%3Abid%3Acred%3Arole-1': () => ({ errorCode: 0, data: { revoked: false } })
  });
  const verifierOk = await main(['did', 'verify', '--config', bookPath, '--node', 'mock-test', '--identity', 'verifier-1', '--input', verifyInput]);
  assert.equal(verifierOk.status, 'failed');
  assert.equal(verifierOk.data.checks.issuerSignature, 'passed');
  assert.equal(verifierOk.data.checks.revocation, 'passed');
  assert.equal(verifierOk.data.checks.issuerTrust, 'failed');
});
