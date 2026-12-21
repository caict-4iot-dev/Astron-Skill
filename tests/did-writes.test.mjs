import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import encryption from '@caict-bif/bif-encryption';
import {
  DidWrites,
  createDidWriteKeystoreSigner,
  didWritePaths,
  readDidWriteRecord
} from '../dist/did-writes.js';
import { signKeystoreDidPayload } from '../dist/keystore.js';
import { Http } from '../dist/http.js';

const standardConfig = {
  network: { family: 'astron-international', name: 'synthetic', expectedChainId: '99' },
  did: {
    platformUrl: 'https://wallet.invalid/prefix',
    credentialUrl: 'https://issuer.invalid/service',
    revocationUrl: 'https://revocation.invalid',
    routeMode: 'standard'
  }
};

const portalConfig = {
  ...standardConfig,
  did: { ...standardConfig.did, routeMode: 'issuer-portal' }
};

const challenge = '001122aabbcc';

function jwsSigningInput(header, payload) {
  const encode = (value) => Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');
  return `${encode(header)}.${encode(payload)}`;
}

function signingMessageHex(value) {
  return /^[0-9a-fA-F]+$/u.test(value) && value.length % 2 === 0
    ? value
    : Buffer.from(value, 'utf8').toString('hex');
}

async function withTempDir(fn) {
  const dir = await mkdtemp(join(tmpdir(), 'astron-did-writes-'));
  try {
    return await fn(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

function fixture({ routeMode = 'standard', algorithm = 'ED25519' } = {}) {
  const account = algorithm === 'SM2' ? encryption.getBidAndKeyPairBySM2() : encryption.getBidAndKeyPair();
  const holderAccount = encryption.generate();
  const loginSigned = [];
  const writeSigned = [];
  const reviews = [];
  const confirmations = [];
  const calls = [];
  const clients = [];
  const state = {
    randomStr: challenge,
    walletToken: 'WALLET_SECRET_TOKEN_001',
    portalToken: 'PORTAL_SECRET_TOKEN_002',
    applyNo: 'apply-001',
    templateBid: 'did:bid:eftemplate001',
    blobId: 'blob-001',
    blob: 'aabbccddeeff0011',
    txHash: 'tx-hash-001',
    payloadId: 'payload-001',
    credentialId: 'did:bid:efcred001',
    bcTxBlob: '1122334455667788',
    hexEncodeIssuePayload: false,
    issuePayloadOverride: undefined,
    submitStatus: 200,
    submitErrorCode: 0,
    submitNetworkError: false,
    submitMessage: 'SECRET_CANARY_REMOTE_ERROR',
    bodyOverride: undefined
  };

  const signer = {
    address: account.encAddress,
    publicKey: account.encPublicKey,
    algorithm,
    reviewLogin: (plan) => {
      reviews.push(plan);
      return true;
    },
    confirmSubmit: (summary) => {
      confirmations.push(summary);
      return true;
    },
    signLoginChallenge: (hex) => {
      loginSigned.push(hex);
      return encryption.sign(hex, account.encPrivateKey);
    },
    signWritePayload: (hex) => {
      writeSigned.push(hex);
      return encryption.sign(hex, account.encPrivateKey);
    }
  };

  let configuredUrls;
  const sdk = {
    configureBidSdk: (urls) => {
      configuredUrls = urls;
    },
    createVcOperations: () => ({
      platform: {
        create: (options) => {
          const platform = {
            options,
            urls: { ...configuredUrls },
            async send(url, body, headers = {}) {
              const response = await options.fetcher(url, {
                method: 'POST',
                body: JSON.stringify(body),
                headers
              });
              const data = await response.json();
              if (data.errorCode !== 0) {
                throw new Error(`SECRET_CANARY ${data.message}`);
              }
              return data.data;
            },
            async login({ bid, signer: local }) {
              const random = await this.send(new URL('server/bid/auth/random', `${this.urls.vcPlatformUrl}/`), { bid });
              const signBlob = await local.sign(random.randomStr);
              const auth = await this.send(new URL('server/bid/auth', `${this.urls.vcPlatformUrl}/`), {
                randomStr: random.randomStr,
                signBlob,
                publicKey: local.publicKey
              });
              return { bid, publicKey: local.publicKey, accessToken: auth.accessToken };
            },
            async loginAsIssuerPortal(input) {
              const session = await this.login(input);
              const exchange = await this.send(
                new URL('api/omp/sp/user/login', `${this.urls.vcCredentialUrl}/`),
                { accessToken: session.accessToken }
              );
              return { ...session, accessToken: exchange.accessToken };
            }
          };
          clients.push(platform);
          return platform;
        }
      },
      holder: {
        create: (platform) => ({
          async assertApplication(session, input) {
            const body = {
              templateId: input.templateId,
              bid: session.bid,
              ...(input.hold === undefined ? {} : { hold: input.hold })
            };
            await platform.send(
              new URL(didWritePaths.assert, `${platform.urls.vcPlatformUrl}/`),
              body,
              { accessToken: session.accessToken }
            );
          },
          async applyCredential(session, input) {
            const body = {
              content: input.rawContent ?? JSON.stringify(input.subject ?? {}),
              templateId: input.templateId,
              bid: session.bid,
              publicKey: session.publicKey,
              ...(input.hold === undefined ? {} : { hold: input.hold }),
              ...(state.bodyOverride ?? {})
            };
            const data = await platform.send(
              new URL(didWritePaths.apply, `${platform.urls.vcPlatformUrl}/`),
              body,
              { accessToken: session.accessToken }
            );
            return data.applyNo;
          }
        })
      },
      issuer: {
        create: (platform) => ({
          async createTemplate(session, input) {
            const blobRoute = platform.options.routes?.templateCreateBlob ?? didWritePaths.templateCreateBlob;
            const submitRoute = platform.options.routes?.templateCreateSubmit ?? didWritePaths.templateCreateSubmit;
            const blob = await platform.send(
              new URL(blobRoute, `${platform.urls.vcCredentialUrl}/`),
              {
                name: input.name,
                industryId: input.industryId,
                categoryId: input.categoryId,
                version: input.version,
                data: input.data,
                userType: input.userType,
                issuerBid: input.issuer.bid,
                ...(input.remark === undefined ? {} : { remark: input.remark })
              },
              { accessToken: session.accessToken }
            );
            const signBlob = await input.issuer.signer.sign(signingMessageHex(blob.blob));
            const submitted = await platform.send(
              new URL(submitRoute, `${platform.urls.vcCredentialUrl}/`),
              {
                blobId: blob.blobId,
                signBlob,
                publicKey: input.issuer.signer.publicKey,
                ...(state.bodyOverride ?? {})
              },
              { accessToken: session.accessToken }
            );
            return { templateBid: submitted.templateBid };
          },
          async issue(session, input) {
            const blobRoute = platform.options.routes?.issueBlob ?? didWritePaths.issueBlob;
            const submitRoute = platform.options.routes?.issueSubmit ?? didWritePaths.issueSubmit;
            const blob = await platform.send(
              new URL(blobRoute, `${platform.urls.vcCredentialUrl}/`),
              {
                applyNo: input.applyNo,
                status: input.status,
                auditBid: input.issuer.bid,
                alg: input.issuer.signer.algorithm,
                ...(input.isSel === undefined ? {} : { isSel: input.isSel }),
                ...(input.reason === undefined ? {} : { reason: input.reason }),
                ...(input.auditContent === undefined ? {} : { auditContent: input.auditContent })
              },
              { accessToken: session.accessToken }
            );
            const rawPayload = blob.payload.includes('.')
              ? blob.payload
              : Buffer.from(blob.payload, 'hex').toString('utf8');
            const signPayload = await input.issuer.signer.sign(signingMessageHex(rawPayload));
            const signBcTxBlob = await input.issuer.signer.sign(signingMessageHex(blob.bcTxBlob));
            const submitResult = await platform.send(
              new URL(submitRoute, `${platform.urls.vcCredentialUrl}/`),
              {
                auditBid: input.issuer.bid,
                payloadId: blob.payloadId,
                signPayload,
                signBcTxBlob,
                publicKey: input.issuer.signer.publicKey,
                ...(state.bodyOverride ?? {})
              },
              { accessToken: session.accessToken }
            );
            return {
              payloadId: blob.payloadId,
              credentialId: submitResult.credentialId,
              payload: rawPayload,
              bcTxBlob: blob.bcTxBlob,
              submitResult
            };
          },
          async reject(session, input) {
            const route = platform.options.routes?.issueDisApprove ?? didWritePaths.issueDisApprove;
            await platform.send(
              new URL(route, `${platform.urls.vcCredentialUrl}/`),
              {
                applyNo: input.applyNo,
                status: 3,
                auditBid: input.issuer.bid,
                alg: input.issuer.signer.algorithm,
                ...(input.reason === undefined ? {} : { reason: input.reason }),
                ...(state.bodyOverride ?? {})
              },
              { accessToken: session.accessToken }
            );
          },
          async revoke(session, input) {
            const blobRoute = platform.options.routes?.revocationBlob ?? didWritePaths.revocationBlob;
            const submitRoute = platform.options.routes?.revocationSubmit ?? didWritePaths.revocationSubmit;
            const blob = await platform.send(
              new URL(blobRoute, `${platform.urls.vcCredentialUrl}/`),
              {
                auditBid: input.issuer.bid,
                credentialBid: input.credentialBid,
                ...(input.auditNodeAddress === undefined ? {} : { auditNodeAddress: input.auditNodeAddress }),
                ...(input.remark === undefined ? {} : { remark: input.remark })
              },
              { accessToken: session.accessToken }
            );
            const signBlob = await input.issuer.signer.sign(signingMessageHex(blob.blob));
            await platform.send(
              new URL(submitRoute, `${platform.urls.vcCredentialUrl}/`),
              {
                blobId: blob.blobId,
                signBlob,
                publicKey: input.issuer.signer.publicKey,
                ...(state.bodyOverride ?? {})
              },
              { accessToken: session.accessToken }
            );
          }
        })
      }
    })
  };

  const transport = async (url, init) => {
    const href = String(url);
    const body = typeof init?.body === 'string' ? JSON.parse(init.body) : undefined;
    calls.push({ url: href, method: init?.method, headers: init?.headers, body });

    if (href.endsWith('/server/bid/auth/random')) {
      return new Response(JSON.stringify({ errorCode: 0, data: { randomStr: state.randomStr } }), { status: 200 });
    }
    if (href.endsWith('/server/bid/auth')) {
      return new Response(JSON.stringify({ errorCode: 0, data: { accessToken: state.walletToken } }), { status: 200 });
    }
    if (href.endsWith('/api/omp/sp/user/login')) {
      return new Response(JSON.stringify({ errorCode: 0, data: { accessToken: state.portalToken } }), { status: 200 });
    }
    if (href.endsWith('/server/credential/assert')) {
      return new Response(JSON.stringify({ errorCode: 0, data: {} }), { status: 200 });
    }
    if (href.endsWith('/create/template/blob') || href.endsWith('/revocation/blob')) {
      return new Response(JSON.stringify({
        errorCode: 0,
        data: { blobId: state.blobId, blob: state.blob, txHash: state.txHash }
      }), { status: 200 });
    }
    if (href.endsWith('/issue/audit/blob')) {
      const defaultJws = jwsSigningInput(
        { alg: 'SM2', typ: 'JWT' },
        {
          id: state.credentialId,
          issuer: account.encAddress,
          templateId: 'tpl-001',
          issuanceDate: '2026-12-15T00:00:00Z',
          validBefore: '2027-12-15T00:00:00Z',
          credentialSubject: { id: holderAccount.encAddress, name: 'Alice' }
        }
      );
      const raw = state.issuePayloadOverride ?? defaultJws;
      const payload = state.hexEncodeIssuePayload ? Buffer.from(raw, 'utf8').toString('hex') : raw;
      return new Response(JSON.stringify({
        errorCode: 0,
        data: { payloadId: state.payloadId, payload, bcTxBlob: state.bcTxBlob }
      }), { status: 200 });
    }

    // Submit endpoints
    if (state.submitNetworkError) {
      throw new Error('SECRET_CANARY_SOCKET_HANGUP');
    }
    if (state.submitStatus !== 200 || state.submitErrorCode !== 0) {
      return new Response(JSON.stringify({ errorCode: state.submitErrorCode, message: state.submitMessage }), {
        status: state.submitStatus
      });
    }
    if (href.endsWith('/server/credential/apply')) {
      return new Response(JSON.stringify({ errorCode: 0, data: { applyNo: state.applyNo } }), { status: 200 });
    }
    if (href.endsWith('/create/template/submit')) {
      return new Response(JSON.stringify({ errorCode: 0, data: { templateBid: state.templateBid } }), { status: 200 });
    }
    if (href.endsWith('/issue/audit/submit')) {
      return new Response(JSON.stringify({
        errorCode: 0,
        data: { credentialId: state.credentialId, txHash: state.txHash }
      }), { status: 200 });
    }
    return new Response(JSON.stringify({ errorCode: 0, data: null }), { status: 200 });
  };

  const config = routeMode === 'issuer-portal' ? portalConfig : standardConfig;
  const writes = () => new DidWrites(config, sdk, new Http(transport, { allowPrivateHosts: true }));

  return { account, holderAccount, signer, loginSigned, writeSigned, reviews, confirmations, calls, clients, state, writes };
}

test('signKeystoreDidPayload and createDidWriteKeystoreSigner isolate DID write payload signing', () => {
  for (const algorithm of ['ED25519', 'SM2']) {
    const account = algorithm === 'SM2' ? encryption.getBidAndKeyPairBySM2() : encryption.getBidAndKeyPair();
    const password = 'SYNTHETIC_DID_WRITE_PASSWORD';
    const keystore = encryption.generateKeyStore(account.encPrivateKey, password);
    const payloadHex = 'aabbccddeeff00112233';

    const directSig = signKeystoreDidPayload(keystore, password, account.encPublicKey, payloadHex);
    assert.equal(encryption.verify(payloadHex, directSig, account.encPublicKey), true);

    assert.throws(() => signKeystoreDidPayload(keystore, password, account.encPublicKey, 'abc'), {
      code: 'KEYSTORE_DID_PAYLOAD'
    });
    assert.throws(() => signKeystoreDidPayload(keystore, password, account.encPublicKey, 'zz11'), {
      code: 'KEYSTORE_DID_PAYLOAD'
    });

    const signer = createDidWriteKeystoreSigner({
      keystore,
      password,
      address: account.encAddress,
      publicKey: account.encPublicKey,
      algorithm,
      reviewLogin: () => true,
      confirmSubmit: () => true
    });
    assert.equal(encryption.verify(challenge, signer.signLoginChallenge(challenge), account.encPublicKey), true);
    assert.equal(encryption.verify(payloadHex, signer.signWritePayload(payloadHex), account.encPublicKey), true);
  }
});

test('holder-apply executes assert+apply, confirms before submit, and updates local record', async () => {
  await withTempDir(async (dir) => {
    const f = fixture();
    const operationId = randomUUID();
    const result = await f.writes().execute(
      { action: 'holder-apply', operationId, templateId: 'tpl-001', subject: { name: 'Alice' }, hold: 1 },
      f.signer,
      { recordDirectory: dir }
    );

    assert.equal(result.status, 'pending');
    assert.equal(result.operationId, operationId);
    assert.equal(result.data.verified, false);
    assert.equal(result.data.reconciliationRequired, true);
    assert.deepEqual(result.data.result, { applyNo: 'apply-001' });
    assert.equal(f.calls.length, 4);
    assert.ok(f.calls[2].url.endsWith('/server/credential/assert'));
    assert.ok(f.calls[3].url.endsWith('/server/credential/apply'));
    assert.equal(f.confirmations.length, 1);
    assert.equal(f.loginSigned.length, 1);
    assert.equal(f.writeSigned.length, 0);
    assert.equal(f.clients[0].options.shouldRetryOn(500), false);

    const record = await readDidWriteRecord(operationId, dir);
    assert.equal(record.status, 'submitted');
    assert.deepEqual(record.remoteIdentifiers, { applyNo: 'apply-001' });
  });
});

test('holder-apply supports assertFirst: false and rawContent', async () => {
  await withTempDir(async (dir) => {
    const f = fixture();
    const result = await f.writes().execute(
      { action: 'holder-apply', templateId: 'tpl-001', rawContent: '{"k":"v"}', assertFirst: false },
      f.signer,
      { recordDirectory: dir }
    );

    assert.equal(result.status, 'pending');
    assert.equal(f.calls.length, 3);
    assert.ok(f.calls[2].url.endsWith('/server/credential/apply'));
    assert.equal(f.calls[2].body.content, '{"k":"v"}');
  });
});

for (const routeMode of ['standard', 'issuer-portal']) {
  test(`issuer-create-template (${routeMode}) verifies blob, confirms with digest, signs and submits`, async () => {
    await withTempDir(async (dir) => {
      const f = fixture({ routeMode });
      const operationId = randomUUID();
      const result = await f.writes().execute(
        {
          action: 'issuer-create-template',
          operationId,
          name: 'Membership',
          industryId: 'ind-1',
          categoryId: 'cat-1',
          version: '1.0.0',
          data: '{"type":"object"}',
          userType: routeMode === 'issuer-portal' ? '0' : 1,
          remark: 'synthetic'
        },
        f.signer,
        { recordDirectory: dir }
      );

      assert.equal(result.status, 'pending');
      assert.deepEqual(result.data.result, { templateBid: 'did:bid:eftemplate001', blobId: 'blob-001' });
      assert.equal(f.calls.length, routeMode === 'issuer-portal' ? 5 : 4);
      const expectedPrefix = routeMode === 'issuer-portal' ? '/api/omp/credential/create/template/' : '/server/vc/create/template/';
      assert.ok(f.calls[f.calls.length - 2].url.includes(`${expectedPrefix}blob`));
      assert.ok(f.calls[f.calls.length - 1].url.includes(`${expectedPrefix}submit`));
      assert.equal(f.confirmations.length, 1);
      assert.equal(f.confirmations[0].signing.blobId, 'blob-001');
      assert.match(f.confirmations[0].signing.digests.blobSha256, /^[a-f0-9]{64}$/u);
      assert.equal(f.writeSigned.length, 1);

      const record = await readDidWriteRecord(operationId, dir);
      assert.equal(record.status, 'submitted');
      assert.equal(record.routeMode, routeMode);
      assert.deepEqual(record.remoteIdentifiers, { templateBid: 'did:bid:eftemplate001' });
    });
  });

  test(`issuer-issue (${routeMode}) inspects JWS claims, handles OMP hex payload, signs twice and submits`, async () => {
    await withTempDir(async (dir) => {
      const f = fixture({ routeMode });
      f.state.hexEncodeIssuePayload = routeMode === 'issuer-portal';
      const operationId = randomUUID();
      const result = await f.writes().execute(
        {
          action: 'issuer-issue',
          operationId,
          applyNo: 'apply-001',
          status: 2,
          isSel: 0,
          expectedHolderBid: f.holderAccount.encAddress,
          expectedTemplateId: 'tpl-001'
        },
        f.signer,
        { recordDirectory: dir }
      );

      assert.equal(result.status, 'pending');
      assert.equal(result.data.result.payloadId, 'payload-001');
      assert.equal(result.data.result.credentialId, 'did:bid:efcred001');
      assert.equal(f.confirmations.length, 1);
      assert.equal(f.confirmations[0].signing.jwsClaims.subjectId, f.holderAccount.encAddress);
      assert.equal(f.confirmations[0].signing.jwsClaims.templateId, 'tpl-001');
      assert.equal(f.writeSigned.length, 2);

      const record = await readDidWriteRecord(operationId, dir);
      assert.equal(record.status, 'submitted');
      assert.deepEqual(record.remoteIdentifiers, { payloadId: 'payload-001', credentialId: 'did:bid:efcred001' });
    });
  });

  test(`issuer-reject (${routeMode}) returns indeterminate for void response and marks record submitted_unverified`, async () => {
    await withTempDir(async (dir) => {
      const f = fixture({ routeMode });
      const operationId = randomUUID();
      const result = await f.writes().execute(
        { action: 'issuer-reject', operationId, applyNo: 'apply-001', reason: 'incomplete' },
        f.signer,
        { recordDirectory: dir }
      );

      assert.equal(result.status, 'indeterminate');
      assert.equal(result.data.submitted, true);
      assert.equal(result.data.verified, false);
      assert.equal(result.data.reconciliationRequired, true);
      assert.ok(result.warnings?.some((w) => w.includes('void')));
      assert.equal(f.calls[f.calls.length - 1].body.status, 3);

      const record = await readDidWriteRecord(operationId, dir);
      assert.equal(record.status, 'submitted_unverified');
    });
  });

  test(`issuer-revoke (${routeMode}) returns indeterminate for void response and marks record submitted_unverified`, async () => {
    await withTempDir(async (dir) => {
      const f = fixture({ routeMode });
      const operationId = randomUUID();
      const result = await f.writes().execute(
        { action: 'issuer-revoke', operationId, credentialBid: 'did:bid:efcred001', remark: 'expired' },
        f.signer,
        { recordDirectory: dir }
      );

      assert.equal(result.status, 'indeterminate');
      assert.equal(result.data.submitted, true);
      assert.equal(result.data.verified, false);
      assert.equal(f.writeSigned.length, 1);
      assert.ok(result.warnings?.some((w) => w.includes('void')));

      const record = await readDidWriteRecord(operationId, dir);
      assert.equal(record.status, 'submitted_unverified');
    });
  });
}

test('rejects login decline, confirmation decline, and identity mismatch without submitting or recording', async () => {
  await withTempDir(async (dir) => {
    const f1 = fixture();
    f1.signer.reviewLogin = () => false;
    const r1 = await f1.writes().execute(
      { action: 'issuer-reject', applyNo: 'apply-001' },
      f1.signer,
      { recordDirectory: dir }
    );
    assert.equal(r1.status, 'cancelled');
    assert.equal(r1.error.code, 'DID_DECLINED');
    assert.equal(f1.calls.length, 0);

    const f2 = fixture();
    const op2 = randomUUID();
    f2.signer.confirmSubmit = () => false;
    const r2 = await f2.writes().execute(
      {
        action: 'issuer-create-template',
        operationId: op2,
        name: 'T',
        industryId: 'i',
        categoryId: 'c',
        version: '1',
        data: '{}',
        userType: 1
      },
      f2.signer,
      { recordDirectory: dir }
    );
    assert.equal(r2.status, 'cancelled');
    assert.equal(r2.error.code, 'DID_DECLINED');
    assert.equal(f2.calls.length, 3); // random + auth + blob only; no submit
    assert.equal(f2.writeSigned.length, 0);
    await assert.rejects(() => readDidWriteRecord(op2, dir), { code: 'JOURNAL' });

    const f3 = fixture();
    const badSigner = { ...f3.signer, algorithm: 'SM2' };
    await assert.rejects(
      () => f3.writes().execute({ action: 'issuer-reject', applyNo: 'apply-001' }, badSigner, { recordDirectory: dir }),
      { code: 'DID_IDENTITY' }
    );
    assert.equal(f3.calls.length, 0);
  });
});

test('rejects duplicate operationId before submit and preserves original record', async () => {
  await withTempDir(async (dir) => {
    const operationId = randomUUID();
    const f1 = fixture();
    const first = await f1.writes().execute(
      { action: 'holder-apply', operationId, templateId: 'tpl-001', subject: { a: 1 } },
      f1.signer,
      { recordDirectory: dir }
    );
    assert.equal(first.status, 'pending');

    const f2 = fixture();
    const duplicate = await f2.writes().execute(
      { action: 'holder-apply', operationId, templateId: 'tpl-001', subject: { a: 1 } },
      f2.signer,
      { recordDirectory: dir }
    );
    assert.equal(duplicate.status, 'failed');
    assert.equal(duplicate.error.code, 'DID_DUPLICATE_OPERATION');
    assert.equal(f2.calls.length, 3); // stopped before apply submit

    const record = await readDidWriteRecord(operationId, dir);
    assert.equal(record.status, 'submitted');
    assert.deepEqual(record.remoteIdentifiers, { applyNo: 'apply-001' });
  });
});

for (const badCase of ['alg-none', 'wrong-issuer', 'wrong-holder', 'wrong-template', 'not-two-parts']) {
  test(`rejects tampered issuer-issue JWS payload (${badCase}) before confirmation or signing`, async () => {
    await withTempDir(async (dir) => {
      const f = fixture();
      const claims = {
        id: 'did:bid:efcred001',
        issuer: badCase === 'wrong-issuer' ? f.holderAccount.encAddress : f.account.encAddress,
        templateId: badCase === 'wrong-template' ? 'tpl-other' : 'tpl-001',
        credentialSubject: { id: badCase === 'wrong-holder' ? f.account.encAddress : f.holderAccount.encAddress }
      };
      f.state.issuePayloadOverride = badCase === 'not-two-parts'
        ? 'only-one-part'
        : jwsSigningInput({ alg: badCase === 'alg-none' ? 'none' : 'ED25519' }, claims);

      const result = await f.writes().execute(
        {
          action: 'issuer-issue',
          applyNo: 'apply-001',
          status: 2,
          expectedHolderBid: f.holderAccount.encAddress,
          expectedTemplateId: 'tpl-001'
        },
        f.signer,
        { recordDirectory: dir }
      );

      assert.equal(result.status, 'failed');
      assert.equal(result.error.code, 'DID_BLOB');
      assert.equal(f.confirmations.length, 0);
      assert.equal(f.writeSigned.length, 0);
      assert.equal(f.calls.length, 3); // no submit
    });
  });
}

test('post-submit network or platform failure returns indeterminate, preserves record, redacts secrets, and never retries', async () => {
  await withTempDir(async (dir) => {
    for (const mode of ['network', 'http', 'platform']) {
      const f = fixture({ routeMode: 'issuer-portal' });
      if (mode === 'network') f.state.submitNetworkError = true;
      else if (mode === 'http') {
        f.state.submitStatus = 500;
        f.state.submitErrorCode = 5001;
      } else {
        f.state.submitStatus = 200;
        f.state.submitErrorCode = 5001;
      }
      const operationId = randomUUID();
      const result = await f.writes().execute(
        { action: 'issuer-reject', operationId, applyNo: 'apply-001' },
        f.signer,
        { recordDirectory: dir }
      );

      assert.equal(result.status, 'indeterminate');
      assert.equal(result.error.code, 'DID_WRITE_INDETERMINATE');
      assert.equal(result.data.submitted, true);
      if (mode === 'network') assert.equal(result.data.failureCategory, 'network_or_unknown');
      else if (mode === 'http') {
        assert.equal(result.data.failureCategory, 'http_error');
        assert.equal(result.data.httpStatus, 500);
      } else {
        assert.equal(result.data.failureCategory, 'platform_error');
        assert.equal(result.data.httpStatus, 200);
        assert.equal(result.data.platformErrorCode, 5001);
      }
      assert.equal(f.calls.length, 4); // 3 portal login + 1 reject submit, no retry

      const serialized = JSON.stringify(result);
      assert.equal(serialized.includes('SECRET_CANARY'), false);
      assert.equal(serialized.includes(f.state.walletToken), false);
      assert.equal(serialized.includes(f.state.portalToken), false);

      const rawRecord = await readFile(join(dir, `${operationId}.json`), 'utf8');
      assert.equal(rawRecord.includes(f.state.walletToken), false);
      assert.equal(rawRecord.includes(f.state.portalToken), false);
      const record = await readDidWriteRecord(operationId, dir);
      assert.equal(record.status, 'indeterminate');
    }
  });
});

test('rejects tampered SDK submit body before sending and validates readDidWriteRecord errors', async () => {
  await withTempDir(async (dir) => {
    const f = fixture();
    f.state.bodyOverride = { applyNo: 'tampered-apply' };
    const result = await f.writes().execute(
      { action: 'issuer-reject', applyNo: 'apply-001' },
      f.signer,
      { recordDirectory: dir }
    );
    assert.equal(result.status, 'failed');
    assert.equal(result.error.code, 'DID_WRITE');
    assert.equal(f.calls.length, 2); // login only; tampered submit rejected before HTTP call

    await assert.rejects(() => readDidWriteRecord('not-a-uuid', dir), { code: 'OPERATION_ID' });
    const badId = randomUUID();
    await writeFile(join(dir, `${badId}.json`), '{"invalid":true}', 'utf8');
    await assert.rejects(() => readDidWriteRecord(badId, dir), { code: 'JOURNAL' });
  });
});
