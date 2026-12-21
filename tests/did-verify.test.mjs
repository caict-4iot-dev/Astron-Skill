import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import encryption from '@caict-bif/bif-encryption';
import {
  BID_CONTRACT_ADDRESSES,
  createBopChainMetadataReader,
  createBopIssuerDocumentReader,
  extractAuthorizedIssuerKeys,
  verifyDidCredential,
  verifyHolderPresentation,
  verifySelectiveDisclosureCredential
} from '../dist/did-verify.js';
import { Bop } from '../dist/bop.js';
import { Http } from '../dist/http.js';
import { publicIdentity } from '../dist/offline.js';

function b64u(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

function signJws(header, payload, privateKey) {
  const h = b64u(header);
  const p = b64u(payload);
  const messageHex = Buffer.from(`${h}.${p}`, 'utf8').toString('hex');
  const sigHex = encryption.sign(messageHex, privateKey);
  return `${h}.${p}.${Buffer.from(sigHex, 'hex').toString('base64url')}`;
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

function makeKeypair(alg = 'ED25519') {
  const kp = alg === 'SM2' ? encryption.getBidAndKeyPairBySM2() : encryption.getBidAndKeyPair();
  const id = publicIdentity(kp.encPublicKey);
  return {
    alg,
    bid: id.address,
    publicKey: id.publicKey,
    rawPublicKey: id.rawPublicKey,
    privateKey: kp.encPrivateKey
  };
}

function makeDdoReader(issuer, overrides = {}) {
  return {
    async get(bid) {
      if (bid !== issuer.bid) return undefined;
      return {
        id: issuer.bid,
        publicKey: [
          {
            id: `${issuer.bid}#key-1`,
            type: issuer.alg,
            controller: issuer.bid,
            publicKeyHex: issuer.rawPublicKey
          }
        ],
        authentication: [`${issuer.bid}#key-1`],
        ...overrides
      };
    }
  };
}

function makeTrustReader({ admins = [], tdsIssuers = [] } = {}) {
  return {
    async get(address, key) {
      if (address === BID_CONTRACT_ADDRESSES.IAM && key === 'admins') {
        return admins.length > 0 ? [{ key: 'admins', value: JSON.stringify(admins) }] : [];
      }
      if (address === BID_CONTRACT_ADDRESSES.TDS && tdsIssuers.includes(key)) {
        return [{ key, value: JSON.stringify({ status: 'active' }) }];
      }
      return [];
    }
  };
}

function makeRevocationTransport({ revoked = false, status = 200, id, issuer, throwError = false } = {}) {
  return async (url) => {
    if (throwError) throw new Error('network down');
    assert.match(String(url), /^https:\/\/revocation\.example\.invalid\/api\/cred\/vc\/revoked\//);
    return new Response(
      JSON.stringify({
        errorCode: 0,
        message: 'ok',
        data: {
          revoked,
          ...(id !== undefined ? { id } : {}),
          ...(issuer !== undefined ? { issuer } : {})
        }
      }),
      { status, headers: { 'content-type': 'application/json' } }
    );
  };
}

function sampleVcPayload(issuerBid, holderBid, overrides = {}) {
  return {
    '@context': ['https://www.w3.org/2018/credentials/v1'],
    id: 'did:bid:cred-001',
    type: ['VerifiableCredential', 'AstronTestCredential'],
    issuer: issuerBid,
    issuanceDate: '2026-01-01T00:00:00Z',
    validBefore: '2027-01-01T00:00:00Z',
    credentialSubject: { id: holderBid, name: 'Alice' },
    ...overrides
  };
}

test('verifyDidCredential passes for valid ED25519 and SM2 credentials via DDO + TDS/IAM + non-revoked', async () => {
  for (const alg of ['ED25519', 'SM2']) {
    const issuer = makeKeypair(alg);
    const holder = makeKeypair('ED25519');
    const payload = sampleVcPayload(issuer.bid, holder.bid);
    const jws = signJws({ alg, typ: 'JWT' }, payload, issuer.privateKey);

    const res = await verifyDidCredential({
      credential: jws,
      revocationUrl: 'https://revocation.example.invalid',
      transport: makeRevocationTransport({ revoked: false, id: payload.id, issuer: issuer.bid }),
      issuerDocumentReader: makeDdoReader(issuer),
      metadataReader: makeTrustReader({ tdsIssuers: [`issuer_${issuer.bid}`] }),
      now: new Date('2026-06-01T00:00:00Z')
    });

    assert.equal(res.status, 'ok');
    assert.equal(res.data.verified, true);
    assert.equal(res.data.revoked, false);
    assert.equal(res.data.checks.issuerAuthorization, 'passed');
    assert.equal(res.data.checks.issuerSignature, 'passed');
    assert.equal(res.data.checks.issuerTrust, 'passed');
    assert.equal(res.data.checks.validity, 'passed');
    assert.equal(res.data.checks.revocation, 'passed');
    assert.equal(res.data.checks.holderPossession, 'skipped');
    assert.equal(res.data.checks.disclosure, 'skipped');
  }
});

test('verifyDidCredential supports proof.jwt envelope and rejects tampered envelope fields', async () => {
  const issuer = makeKeypair('ED25519');
  const holder = makeKeypair('ED25519');
  const payload = sampleVcPayload(issuer.bid, holder.bid);
  const jws = signJws({ alg: 'ED25519' }, payload, issuer.privateKey);
  const envelope = {
    '@context': payload['@context'],
    type: payload.type,
    issuer: { id: issuer.bid },
    issuanceDate: payload.issuanceDate,
    validBefore: payload.validBefore,
    credentialSubject: payload.credentialSubject,
    proof: { type: 'JsonWebSignature2020', jwt: jws }
  };

  const ok = await verifyDidCredential({
    credential: JSON.stringify(envelope),
    revocationUrl: 'https://revocation.example.invalid',
    transport: makeRevocationTransport({ revoked: false }),
    issuerDocumentReader: makeDdoReader(issuer),
    metadataReader: makeTrustReader({ admins: [issuer.bid] }),
    now: new Date('2026-06-01T00:00:00Z')
  });
  assert.equal(ok.status, 'ok');

  const tampered = { ...envelope, credentialSubject: { id: holder.bid, name: 'Mallory' } };
  const bad = await verifyDidCredential({
    credential: JSON.stringify(tampered),
    revocationUrl: 'https://revocation.example.invalid',
    transport: makeRevocationTransport({ revoked: false }),
    issuerDocumentReader: makeDdoReader(issuer),
    metadataReader: makeTrustReader({ admins: [issuer.bid] }),
    now: new Date('2026-06-01T00:00:00Z')
  });
  assert.equal(bad.status, 'failed');
  assert.equal(bad.data.checks.format, 'failed');
});

test('verifyDidCredential enforces issuer authorization and strict algorithm matching (no fallback)', async () => {
  const issuerEd = makeKeypair('ED25519');
  const holder = makeKeypair('ED25519');
  const payload = sampleVcPayload(issuerEd.bid, holder.bid);

  // Header claims SM2 while signed by ED25519 key -> must fail strictly without fallback.
  const algMismatchJws = signJws({ alg: 'SM2' }, payload, issuerEd.privateKey);
  const mismatchRes = await verifyDidCredential({
    credential: algMismatchJws,
    revocationUrl: 'https://revocation.example.invalid',
    transport: makeRevocationTransport({ revoked: false }),
    issuerDocumentReader: makeDdoReader(issuerEd),
    metadataReader: makeTrustReader({ admins: [issuerEd.bid] }),
    now: new Date('2026-06-01T00:00:00Z')
  });
  assert.equal(mismatchRes.status, 'failed');
  assert.equal(mismatchRes.data.checks.issuerSignature, 'failed');

  // Key not listed in authentication array -> unauthorized.
  const validJws = signJws({ alg: 'ED25519' }, payload, issuerEd.privateKey);
  const unauthRes = await verifyDidCredential({
    credential: validJws,
    revocationUrl: 'https://revocation.example.invalid',
    transport: makeRevocationTransport({ revoked: false }),
    issuerDocumentReader: makeDdoReader(issuerEd, { authentication: [`${issuerEd.bid}#other-key`] }),
    metadataReader: makeTrustReader({ admins: [issuerEd.bid] }),
    now: new Date('2026-06-01T00:00:00Z')
  });
  assert.equal(unauthRes.status, 'failed');
  assert.equal(unauthRes.data.checks.issuerAuthorization, 'failed');
  assert.deepEqual(extractAuthorizedIssuerKeys(issuerEd.bid, {
    id: issuerEd.bid,
    publicKey: [{ id: `${issuerEd.bid}#k1`, type: 'ED25519', controller: holder.bid, publicKeyHex: issuerEd.rawPublicKey }]
  }), []);
});

test('verifyDidCredential fails on untrusted issuer, expired/future validity, and post-revocation re-check', async () => {
  const issuer = makeKeypair('ED25519');
  const holder = makeKeypair('ED25519');
  const payload = sampleVcPayload(issuer.bid, holder.bid);
  const jws = signJws({ alg: 'ED25519' }, payload, issuer.privateKey);

  // Untrusted issuer
  const untrusted = await verifyDidCredential({
    credential: jws,
    revocationUrl: 'https://revocation.example.invalid',
    transport: makeRevocationTransport({ revoked: false }),
    issuerDocumentReader: makeDdoReader(issuer),
    metadataReader: makeTrustReader(),
    now: new Date('2026-06-01T00:00:00Z')
  });
  assert.equal(untrusted.status, 'failed');
  assert.equal(untrusted.data.checks.issuerTrust, 'failed');

  // Future issuanceDate
  const notYetValid = await verifyDidCredential({
    credential: jws,
    revocationUrl: 'https://revocation.example.invalid',
    transport: makeRevocationTransport({ revoked: false }),
    issuerDocumentReader: makeDdoReader(issuer),
    metadataReader: makeTrustReader({ admins: [issuer.bid] }),
    now: new Date('2025-12-31T23:59:59Z')
  });
  assert.equal(notYetValid.status, 'failed');
  assert.equal(notYetValid.data.checks.validity, 'failed');

  // Expired
  const expired = await verifyDidCredential({
    credential: jws,
    revocationUrl: 'https://revocation.example.invalid',
    transport: makeRevocationTransport({ revoked: false }),
    issuerDocumentReader: makeDdoReader(issuer),
    metadataReader: makeTrustReader({ admins: [issuer.bid] }),
    now: new Date('2027-01-01T00:00:00Z')
  });
  assert.equal(expired.status, 'failed');
  assert.equal(expired.data.checks.validity, 'failed');

  // Pre-revocation pass -> revoke -> post-revocation fail
  let isRevoked = false;
  const dynamicTransport = async () => new Response(
    JSON.stringify({ errorCode: 0, message: 'ok', data: { revoked: isRevoked, id: payload.id, issuer: issuer.bid } }),
    { status: 200, headers: { 'content-type': 'application/json' } }
  );
  const beforeRevoke = await verifyDidCredential({
    credential: jws,
    revocationUrl: 'https://revocation.example.invalid',
    transport: dynamicTransport,
    issuerDocumentReader: makeDdoReader(issuer),
    metadataReader: makeTrustReader({ admins: [issuer.bid] }),
    now: new Date('2026-06-01T00:00:00Z')
  });
  assert.equal(beforeRevoke.status, 'ok');

  isRevoked = true;
  const afterRevoke = await verifyDidCredential({
    credential: jws,
    revocationUrl: 'https://revocation.example.invalid',
    transport: dynamicTransport,
    issuerDocumentReader: makeDdoReader(issuer),
    metadataReader: makeTrustReader({ admins: [issuer.bid] }),
    now: new Date('2026-06-01T00:00:00Z')
  });
  assert.equal(afterRevoke.status, 'failed');
  assert.equal(afterRevoke.error.code, 'VC_REVOKED');
  assert.equal(afterRevoke.data.revoked, true);
  assert.equal(afterRevoke.data.checks.revocation, 'failed');
});

test('verifyDidCredential fails closed when revocationUrl is missing, non-HTTPS, errors, or mismatches id', async () => {
  const issuer = makeKeypair('ED25519');
  const holder = makeKeypair('ED25519');
  const payload = sampleVcPayload(issuer.bid, holder.bid);
  const jws = signJws({ alg: 'ED25519' }, payload, issuer.privateKey);
  const base = {
    credential: jws,
    issuerDocumentReader: makeDdoReader(issuer),
    metadataReader: makeTrustReader({ admins: [issuer.bid] }),
    now: new Date('2026-06-01T00:00:00Z')
  };

  const missingUrl = await verifyDidCredential(base);
  assert.equal(missingUrl.status, 'failed');
  assert.equal(missingUrl.data.checks.revocation, 'failed');

  const httpUrl = await verifyDidCredential({ ...base, revocationUrl: 'http://revocation.example.invalid', transport: makeRevocationTransport() });
  assert.equal(httpUrl.status, 'failed');
  assert.equal(httpUrl.data.checks.revocation, 'failed');

  const networkErr = await verifyDidCredential({ ...base, revocationUrl: 'https://revocation.example.invalid', transport: makeRevocationTransport({ throwError: true }) });
  assert.equal(networkErr.status, 'failed');
  assert.equal(networkErr.data.checks.revocation, 'failed');

  const idMismatch = await verifyDidCredential({ ...base, revocationUrl: 'https://revocation.example.invalid', transport: makeRevocationTransport({ revoked: false, id: 'did:bid:other' }) });
  assert.equal(idMismatch.status, 'failed');
  assert.equal(idMismatch.data.checks.revocation, 'failed');
});

test('verifyHolderPresentation verifies holder possession, challenge/domain/freshness, and blocks replay', async () => {
  const holder = makeKeypair('ED25519');
  const other = makeKeypair('ED25519');
  const payload = {
    type: 'AstronHolderPresentation',
    holder: holder.bid,
    challenge: 'chal-2026-abc',
    nonce: 'nonce-once-001',
    domain: 'verifier.example.invalid',
    issuedAt: '2026-06-01T00:00:00Z',
    expiresAt: '2026-06-01T00:05:00Z',
    credentialIds: ['did:bid:cred-001']
  };
  const vp = signJws({ alg: 'ED25519' }, payload, holder.privateKey);
  const usedNonces = new Set();
  const consumeNonce = (nonce) => {
    if (usedNonces.has(nonce)) return false;
    usedNonces.add(nonce);
    return true;
  };

  const first = await verifyHolderPresentation({
    presentation: vp,
    expectedChallenge: 'chal-2026-abc',
    expectedDomain: 'verifier.example.invalid',
    holderPublicKey: holder.publicKey,
    expectedCredentialIds: ['did:bid:cred-001'],
    consumeNonce,
    now: new Date('2026-06-01T00:02:00Z')
  });
  assert.equal(first.status, 'ok');
  assert.equal(first.data.verified, true);
  assert.equal(first.data.checks.antiReplay, 'passed');

  // Replay with same nonce must fail
  const replay = await verifyHolderPresentation({
    presentation: vp,
    expectedChallenge: 'chal-2026-abc',
    expectedDomain: 'verifier.example.invalid',
    holderPublicKey: holder.publicKey,
    expectedCredentialIds: ['did:bid:cred-001'],
    consumeNonce,
    now: new Date('2026-06-01T00:02:00Z')
  });
  assert.equal(replay.status, 'failed');
  assert.equal(replay.error.code, 'VP_REPLAY');
  assert.equal(replay.data.checks.antiReplay, 'failed');

  // Wrong holder public key fails binding
  const wrongHolder = await verifyHolderPresentation({
    presentation: vp,
    expectedChallenge: 'chal-2026-abc',
    expectedDomain: 'verifier.example.invalid',
    holderPublicKey: other.publicKey,
    consumeNonce: () => true,
    now: new Date('2026-06-01T00:02:00Z')
  });
  assert.equal(wrongHolder.status, 'failed');
  assert.equal(wrongHolder.data.checks.holderBinding, 'failed');
});

test('verifySelectiveDisclosureCredential validates commitments & hash-only signature separately from standard VC check', async () => {
  const issuer = makeKeypair('ED25519');
  const holder = makeKeypair('ED25519');
  const sha256 = (text) => createHash('sha256').update(text, 'utf8').digest('hex');
  const nameHash = sha256('Alice' + 'salt-1');
  const ageHash = sha256('30' + 'salt-2');

  const hashOnlyPayload = {
    '@context': ['https://www.w3.org/2018/credentials/v1'],
    id: 'did:bid:cred-sd-001',
    type: ['VerifiableCredential'],
    issuer: issuer.bid,
    issuanceDate: '2026-01-01T00:00:00Z',
    parseType: 'sel-disclose-ED25519',
    credentialSubject: {
      id: holder.bid,
      name: { hash: nameHash },
      age: { hash: ageHash }
    }
  };
  const headerPart = Buffer.from(canonicalJson({ alg: 'ED25519' }), 'utf8').toString('base64url');
  const hashOnlyPart = Buffer.from(canonicalJson(hashOnlyPayload), 'utf8').toString('base64url');
  const sigHex = encryption.sign(Buffer.from(`${headerPart}.${hashOnlyPart}`, 'utf8').toString('hex'), issuer.privateKey);
  const sigPart = Buffer.from(sigHex, 'hex').toString('base64url');

  const partialPayload = {
    ...hashOnlyPayload,
    credentialSubject: {
      id: holder.bid,
      name: { value: 'Alice', salt: 'salt-1', hash: nameHash },
      age: { hash: ageHash }
    }
  };
  const disclosedJws = `${headerPart}.${Buffer.from(canonicalJson(partialPayload), 'utf8').toString('base64url')}.${sigPart}`;

  // Standard VC verifier must reject selective disclosure and direct to separate protocol
  const std = await verifyDidCredential({
    credential: disclosedJws,
    revocationUrl: 'https://revocation.example.invalid',
    transport: makeRevocationTransport({ revoked: false }),
    issuerDocumentReader: makeDdoReader(issuer),
    metadataReader: makeTrustReader({ admins: [issuer.bid] })
  });
  assert.equal(std.status, 'failed');
  assert.equal(std.error.code, 'VC_DISCLOSURE_SEPARATE');

  // Separate selective disclosure verifier succeeds
  const ok = verifySelectiveDisclosureCredential({ credential: disclosedJws, issuerPublicKey: issuer.publicKey });
  assert.equal(ok.status, 'ok');
  assert.equal(ok.data.verified, true);
  assert.deepEqual(ok.data.disclosedFields, ['name']);
  assert.deepEqual(ok.data.hiddenFields, ['age']);

  // Tampered disclosed value fails commitment check
  const tamperedPayload = {
    ...hashOnlyPayload,
    credentialSubject: {
      id: holder.bid,
      name: { value: 'Bob', salt: 'salt-1', hash: nameHash },
      age: { hash: ageHash }
    }
  };
  const tamperedJws = `${headerPart}.${Buffer.from(canonicalJson(tamperedPayload), 'utf8').toString('base64url')}.${sigPart}`;
  const bad = verifySelectiveDisclosureCredential({ credential: tamperedJws, issuerPublicKey: issuer.publicKey });
  assert.equal(bad.status, 'failed');
  assert.equal(bad.data.checks.commitments, 'failed');
});

test('BOP-backed DDO and metadata readers verify ED25519 (TDS map) and SM2 (IAM metadatas) credentials', async () => {
  const bopConfig = {
    network: { family: 'astron-international', name: 'mock-bop' },
    bop: { url: 'https://bop.example.invalid' }
  };

  // 1. ED25519 issuer: snake_case query_rets object result + TDS map-shaped getAccountMetaData
  const edIssuer = makeKeypair('ED25519');
  const holder = makeKeypair('ED25519');
  const edPayload = sampleVcPayload(edIssuer.bid, holder.bid, { id: 'did:bid:cred-bop-ed' });
  const edJws = signJws({ alg: 'ED25519', typ: 'JWT' }, edPayload, edIssuer.privateKey);
  const edDdoDoc = {
    id: edIssuer.bid,
    publicKey: [{ id: `${edIssuer.bid}#key-1`, type: 'ED25519', controller: edIssuer.bid, publicKeyHex: edIssuer.rawPublicKey }],
    authentication: [`${edIssuer.bid}#key-1`]
  };

  const edBop = new Bop(bopConfig, { apiKey: 'synthetic-key' }, new Http(async (url, init) => {
    const parsed = new URL(String(url));
    if (parsed.pathname.endsWith('/callContract')) {
      const body = JSON.parse(String(init.body));
      assert.equal(body.contract_address, BID_CONTRACT_ADDRESSES.DDO);
      assert.equal(body.opt_type, 2);
      assert.deepEqual(JSON.parse(body.input), { method: 'queryBid', params: { id: edIssuer.bid } });
      return Response.json({
        error_code: 0,
        result: { query_rets: [{ result: { type: 'string', value: JSON.stringify(edDdoDoc) } }] }
      });
    }
    if (parsed.pathname.endsWith('/getAccountMetaData')) {
      const addr = parsed.searchParams.get('address');
      const key = parsed.searchParams.get('key');
      if (addr === BID_CONTRACT_ADDRESSES.IAM && key === 'admins') {
        return Response.json({ error_code: 0, result: null });
      }
      if (addr === BID_CONTRACT_ADDRESSES.TDS && key === `issuer_${edIssuer.bid}`) {
        return Response.json({
          error_code: 0,
          result: { [`issuer_${edIssuer.bid}`]: { key: `issuer_${edIssuer.bid}`, value: JSON.stringify({ status: 'active' }), version: 1 } }
        });
      }
    }
    throw new Error(`Unexpected BOP request: ${parsed.href}`);
  }));

  const edRes = await verifyDidCredential({
    credential: edJws,
    revocationUrl: 'https://revocation.example.invalid',
    transport: makeRevocationTransport({ revoked: false, id: edPayload.id, issuer: edIssuer.bid }),
    issuerDocumentReader: createBopIssuerDocumentReader(edBop),
    metadataReader: createBopChainMetadataReader(edBop),
    now: new Date('2026-06-01T00:00:00Z')
  });
  assert.equal(edRes.status, 'ok');
  assert.equal(edRes.data.verified, true);

  // 2. SM2 issuer: camelCase queryRets stringified result + IAM metadatas array shape
  const sm2Issuer = makeKeypair('SM2');
  const sm2Payload = sampleVcPayload(sm2Issuer.bid, holder.bid, { id: 'did:bid:cred-bop-sm2' });
  const sm2Jws = signJws({ alg: 'SM2', typ: 'JWT' }, sm2Payload, sm2Issuer.privateKey);
  const sm2DdoDoc = {
    id: sm2Issuer.bid,
    publicKey: [{ id: `${sm2Issuer.bid}#key-1`, type: 'SM2', controller: sm2Issuer.bid, publicKeyHex: sm2Issuer.rawPublicKey }],
    authentication: [`${sm2Issuer.bid}#key-1`]
  };

  const sm2Bop = new Bop(bopConfig, { apiKey: 'synthetic-key' }, new Http(async (url) => {
    const parsed = new URL(String(url));
    if (parsed.pathname.endsWith('/callContract')) {
      return Response.json({
        errorCode: 0,
        result: { queryRets: [{ result: JSON.stringify({ type: 'string', value: JSON.stringify(sm2DdoDoc) }) }] }
      });
    }
    if (parsed.pathname.endsWith('/getAccountMetaData')) {
      return Response.json({
        error_code: 0,
        result: { metadatas: [{ key: 'admins', value: JSON.stringify([sm2Issuer.bid]) }] }
      });
    }
    throw new Error(`Unexpected BOP request: ${parsed.href}`);
  }));

  const sm2Res = await verifyDidCredential({
    credential: sm2Jws,
    revocationUrl: 'https://revocation.example.invalid',
    transport: makeRevocationTransport({ revoked: false, id: sm2Payload.id, issuer: sm2Issuer.bid }),
    issuerDocumentReader: createBopIssuerDocumentReader(sm2Bop),
    metadataReader: createBopChainMetadataReader(sm2Bop),
    now: new Date('2026-06-01T00:00:00Z')
  });
  assert.equal(sm2Res.status, 'ok');
  assert.equal(sm2Res.data.verified, true);
});

test('BOP-backed DDO and metadata readers handle 10706 not-found and fail closed on malformed or error responses', async () => {
  const bopConfig = {
    network: { family: 'astron-international', name: 'mock-bop' },
    bop: { url: 'https://bop.example.invalid' }
  };
  const issuer = makeKeypair('ED25519');

  // DDO 10706 -> undefined (not found)
  const notFoundBop = new Bop(bopConfig, { apiKey: 'synthetic-key' }, new Http(async (url) => {
    const parsed = new URL(String(url));
    if (parsed.pathname.endsWith('/callContract')) {
      return Response.json({ error_code: 0, result: { query_rets: [{ error: { data: '10706: bid not found' } }] } });
    }
    return Response.json({ error_code: 0, result: null });
  }));
  assert.equal(await createBopIssuerDocumentReader(notFoundBop).get(issuer.bid), undefined);
  assert.deepEqual(await createBopChainMetadataReader(notFoundBop).get(BID_CONTRACT_ADDRESSES.TDS, `issuer_${issuer.bid}`), []);

  // DDO non-zero error_code and non-10706 contract error -> reject
  const errCodeBop = new Bop(bopConfig, { apiKey: 'synthetic-key' }, new Http(async () =>
    Response.json({ error_code: 4, error_desc: 'failed' })
  ));
  await assert.rejects(() => createBopIssuerDocumentReader(errCodeBop).get(issuer.bid));
  await assert.rejects(() => createBopChainMetadataReader(errCodeBop).get(BID_CONTRACT_ADDRESSES.IAM, 'admins'));

  const contractErrBop = new Bop(bopConfig, { apiKey: 'synthetic-key' }, new Http(async () =>
    Response.json({ error_code: 0, result: { query_rets: [{ error: { data: '99999: vm error' } }] } })
  ));
  await assert.rejects(() => createBopIssuerDocumentReader(contractErrBop).get(issuer.bid));

  // Malformed metadata entry -> reject
  const badMetaBop = new Bop(bopConfig, { apiKey: 'synthetic-key' }, new Http(async () =>
    Response.json({ error_code: 0, result: [{ key: 'admins', value: 12345 }] })
  ));
  await assert.rejects(() => createBopChainMetadataReader(badMetaBop).get(BID_CONTRACT_ADDRESSES.IAM, 'admins'));
});
