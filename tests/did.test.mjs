import test from 'node:test';
import { createPublicKey, verify } from 'node:crypto';
import assert from 'node:assert/strict';
import encryption from '@caict-bif/bif-encryption';
import { DidReads, createDidKeystoreSigner, didReadPaths } from '../dist/did.js';
import { Http } from '../dist/http.js';

const config = {
  network: { family: 'astron-international', name: 'synthetic', expectedChainId: '99' },
  did: { platformUrl: 'https://wallet.invalid/prefix', credentialUrl: 'https://issuer.invalid/service', revocationUrl: 'https://revocation.invalid', routeMode: 'standard' }
};
const challenge = '001122aabbcc';
function download(holder, id = 'credential') {
  const vc = JSON.stringify({ '@context': ['urn:test'], id, type: ['VerifiableCredential'], issuer: 'issuer', issuanceDate: '2026-01-01', credentialSubject: { id: holder } });
  return { vc, jws: ['{"alg":"ED25519"}', vc].map(s => Buffer.from(s).toString('base64url')).join('.') + '.AQ', issueBid: 'issuer', issueName: 'test' };
}

for (const mode of ['holder', 'id', 'issuer', 'vc', 'jws', 'applyNo', 'issuerBid', 'credentialBid']) test('reject conflicting DID response ' + mode, async () => {
  const f = fixture();
  const detail = ['applyNo', 'issuerBid', 'credentialBid'].includes(mode);
  const request = detail ? { query: 'issuer-application-detail', applyNo: 'application', credentialBid: 'credential' } : samples[5];
  f.state.response = detail ? { [mode]: 'other' } : download(mode === 'holder' ? 'other' : f.signer.address, mode === 'id' ? 'other' : 'credential');
  if (mode === 'issuer') f.state.response.issueBid = 'other';
  if (mode === 'vc') f.state.response.vc = '{}';
  if (mode === 'jws') f.state.response.jws = 'invalid';
  const result = await f.reads().query(request, f.signer);
  assert.equal(f.calls.length, 3);
  assert.equal(result.status, 'failed');
});

test('DID Keystore signer binds review callback and challenge signing', () => {
  const account = encryption.generate();
  const password = 'SYNTHETIC_DID_PASSWORD';
  const keystore = encryption.generateKeyStore(account.encPrivateKey, password);
  const reviews = [];
  const signer = createDidKeystoreSigner({ keystore, password, address: account.encAddress, publicKey: account.encPublicKey, algorithm: 'ED25519', reviewLogin: (plan) => { reviews.push(plan); return true; } });
  assert.equal(signer.reviewLogin({ bid: account.encAddress, publicKey: account.encPublicKey, request: { query: 'holder-recommended', pageStart: 1, pageSize: 10 }, urls: ['https://wallet.invalid/auth'] }), true);
  assert.equal(encryption.verify(challenge, signer.sign(challenge), account.encPublicKey), true);
  assert.deepEqual(reviews[0].request, { query: 'holder-recommended', pageStart: 1, pageSize: 10 });
  assert.throws(() => signer.sign('001'), { code: 'KEYSTORE_CHALLENGE' });
});
const samples = [
  { query: 'holder-template', templateId: 'template', lang: 'en' },
  { query: 'holder-recommended', pageStart: 1, pageSize: 10 },
  { query: 'holder-credentials', pageStart: 1, pageSize: 10 },
  { query: 'holder-pending', pageStart: 1, pageSize: 10 },
  { query: 'holder-application-status', applyNo: 'application' },
  { query: 'holder-download', credentialId: 'credential' },
  { query: 'issuer-applications', pageStart: 1, pageSize: 10, status: [1] },
  { query: 'issuer-application-detail', applyNo: 'application' },
  { query: 'issuer-templates', pageStart: 1, pageSize: 10, auditStatus: 1 },
  { query: 'issuer-industries' },
  { query: 'issuer-categories' }
];

function fixture() {
  const account = encryption.generate();
  const signed = [];
  const signer = { address: account.encAddress, publicKey: account.encPublicKey, algorithm: 'ED25519', sign: (hex) => { signed.push(hex); return encryption.sign(hex, account.encPrivateKey); } };
  signer.reviewLogin = () => true;
  const calls = [];
  const clients = [];
  const state = { response: { synthetic: true }, status: 200, errorCode: 0, randomStr: challenge };
  let urls;
  const sdk = {
    configureBidSdk: (value) => { urls = value; },
    createVcOperations: () => {
      const methods = (platform, role) => {
        const invoke = async (method, _session, input = {}) => {
          const mapping = { getTemplate: 'holder-template', listRecommendedCredentials: 'holder-recommended', listCredentials: 'holder-credentials', listPendingApplications: 'holder-pending', getApplicationStatus: 'holder-application-status', downloadCredential: 'holder-download', listApplications: 'issuer-applications', getApplicationDetail: 'issuer-application-detail', listTemplates: 'issuer-templates', listIndustries: 'issuer-industries', listCategories: 'issuer-categories' };
          const query = mapping[method];
          const body = typeof input === 'string' ? { applyNo: input } : Object.fromEntries(Object.entries(input).filter(([key]) => key !== 'query'));
          if (method === 'listRecommendedCredentials') body.type = '2';
          if (method === 'listPendingApplications') body.applyerBid = _session.bid;
          if (method === 'getApplicationStatus') Object.assign(body, { pageStart: 1, pageSize: 2 });
          if (method === 'downloadCredential') body.userBid = _session.bid;
          if (method === 'listApplications' || method === 'listTemplates') body.issuerBid = _session.bid;
          Object.assign(body, state.override);
          if (method === 'getApplicationStatus') {
            await platform.post(new URL(didReadPaths[query], platform.urls.vcPlatformUrl + '/'), body);
            return state.normalized ?? { status: '1' };
          }
          const portalKey = { listApplications: 'applyList', getApplicationDetail: 'applyDetail', listTemplates: 'templateManageList', listIndustries: 'industryList', listCategories: 'categoryList' }[method];
          return platform.post(new URL(platform.options.routes?.[portalKey] ?? didReadPaths[query], `${role === 'holder' ? platform.urls.vcPlatformUrl : platform.urls.vcCredentialUrl}/`), body);
        };
        return Object.fromEntries(['getTemplate', 'listRecommendedCredentials', 'listCredentials', 'listPendingApplications', 'getApplicationStatus', 'downloadCredential', 'listApplications', 'getApplicationDetail', 'listTemplates', 'listIndustries', 'listCategories'].map((name) => [name, (...args) => invoke(name, ...args)]));
      };
      return {
        platform: { create: (options) => {
          const platform = {
            options, urls: { ...urls },
            async send(url, body, headers = {}) {
              const response = await options.fetcher(url, { method: 'POST', body: JSON.stringify(body), headers });
              const data = await response.json();
              if (data.errorCode !== 0) throw new Error(`SECRET_CANARY ${data.message}`);
              return data.data;
            },
            async login({ bid, signer: local }) {
              this.signer = local;
              const random = await this.send(new URL('server/bid/auth/random', `${this.urls.vcPlatformUrl}/`), { bid });
              const signBlob = await local.sign(random.randomStr);
              const auth = await this.send(new URL('server/bid/auth', `${this.urls.vcPlatformUrl}/`), { randomStr: random.randomStr, signBlob, publicKey: local.publicKey });
              this.token = auth.accessToken;
              return { bid, publicKey: local.publicKey, accessToken: auth.accessToken };
            },
            async loginAsIssuerPortal(input) {
              const session = await this.login(input);
              const exchange = await this.send(new URL('api/omp/sp/user/login', `${this.urls.vcCredentialUrl}/`), { accessToken: session.accessToken });
              this.token = exchange.accessToken;
              return { ...session, accessToken: this.token };
            },
            post(url, body) { return this.send(url, body, { accessToken: this.token }); }
          };
          clients.push(platform);
          return platform;
        } },
        holder: { create: (platform) => methods(platform, 'holder') },
        issuer: { create: (platform) => methods(platform, 'issuer') }
      };
    }
  };
  const http = new Http(async (url, options) => {
    calls.push({ url: String(url), ...options, body: JSON.parse(options.body) });
    const path = new URL(url).pathname;
    const data = path.endsWith('/auth/random') ? { randomStr: state.randomStr } : path.endsWith('/auth') ? { accessToken: `SECRET_CANARY_token_${clients.length}` } : path.endsWith('/sp/user/login') ? { accessToken: `SECRET_CANARY_portal_${clients.length}` } : state.response;
    return new Response(JSON.stringify({ errorCode: path.includes('/auth') ? 0 : state.errorCode, message: 'SECRET_CANARY_remote', data }), { status: path.includes('/auth') ? 200 : state.status });
  });
  return { config: structuredClone(config), sdk, http, signer, signed, calls, clients, state, reads() { return new DidReads(this.config, sdk, http); } };
}

for (const [routeMode, sample] of [['standard', { query: 'holder-recommended', pageStart: 1, pageSize: 10 }], ['issuer-portal', { query: 'issuer-templates', pageStart: 1, pageSize: 10, auditStatus: 1 }]]) test('DID Keystore signer completes ' + routeMode + ' read flow', async () => {
  const f = fixture();
  const account = encryption.generate();
  const password = 'SYNTHETIC_DID_FLOW_PASSWORD';
  const keystore = encryption.generateKeyStore(account.encPrivateKey, password);
  const reviews = [];
  f.config.did.routeMode = routeMode;
  f.signer = createDidKeystoreSigner({ keystore, password, address: account.encAddress, publicKey: account.encPublicKey, algorithm: 'ED25519', reviewLogin: async plan => { reviews.push(structuredClone(plan)); return true; } });
  const result = await f.reads().query(sample, f.signer);
  assert.equal(result.status, 'ok');
  assert.equal(reviews.length, 1);
  assert.deepEqual(reviews[0].request, sample);
  assert.deepEqual(reviews[0].urls, f.calls.map(call => call.url));
  const auth = f.calls[1];
  assert.equal(auth.body.randomStr, challenge);
  const key = createPublicKey({ format: 'jwk', key: {
    kty: 'OKP', crv: 'Ed25519', x: Buffer.from(account.encPublicKey.slice(6), 'hex').toString('base64url')
  } });
  const signature = Buffer.from(auth.body.signBlob, 'hex');
  assert.equal(verify(null, Buffer.from(challenge, 'hex'), key, signature), true);
  assert.equal(verify(null, Buffer.from(challenge, 'utf8'), key, signature), false);
});

for (const route of ['standard', 'issuer-portal']) for (const mode of ['omitted', 'shared', 'separate']) test(`DID ${route} revocation URL: ${mode}`, async () => {
  const f = fixture();
  const configure = f.sdk.configureBidSdk;
  let settings;
  f.sdk.configureBidSdk = (urls) => { settings = urls; configure(urls); };
  f.config.did.routeMode = route;
  if (mode === 'omitted') delete f.config.did.revocationUrl;
  if (mode === 'shared') f.config.did.revocationUrl = f.config.did.credentialUrl;
  for (const sample of samples) {
    f.state.response = sample.query === 'holder-application-status'
      ? { page: { pageStart: 1, pageSize: 2, pageTotal: 1 }, dataList: [{ applyNo: sample.applyNo, status: '1' }] }
      : { synthetic: true };
    if (sample.query === 'holder-download') f.state.response = download(f.signer.address);
    assert.equal((await f.reads().query(sample, f.signer)).status, 'ok');
    assert.equal(Object.hasOwn(settings, 'vcRevocationUrl'), mode !== 'omitted');
    assert.equal(settings.vcRevocationUrl, f.config.did.revocationUrl);
  }
});

test('DID rejects invalid revocation URL and missing required services before login', () => {
  const f = fixture();
  for (const change of [{ revocationUrl: 'http://unsafe.invalid' }, { platformUrl: undefined }, { credentialUrl: undefined }]) {
    assert.throws(() => new DidReads({ ...config, did: { ...config.did, ...change } }, f.sdk, f.http), { code: 'CONFIG' });
  }
  assert.deepEqual(f.signed, []);
  assert.deepEqual(f.calls, []);
});

for (const sample of samples) test('reject changed SDK body: ' + sample.query, async () => {
  const f = fixture();
  f.state.override = sample.query === 'holder-download' ? { userBid: 'other' } : { pageSize: 999 };
  const result = await f.reads().query(sample, f.signer);
  assert.equal(result.status, 'failed');
  assert.equal(f.calls.length, 2);
});

for (const sample of samples) test(`read-only DID query dispatches ${sample.query} without exposing session`, async () => {
  const f = fixture();
  const statusQuery = sample.query === 'holder-application-status';
  if (sample.query === 'holder-download') f.state.response = download(f.signer.address);
  if (statusQuery) f.state.response = { page: { pageStart: 1, pageSize: 2, pageTotal: 1 }, dataList: [{ applyNo: sample.applyNo, status: 1, credentialBid: null }] };
  const result = await f.reads().query(sample, f.signer);
  assert.equal(result.status, 'ok');
  assert.deepEqual(result.data.result, statusQuery ? { status: '1', ownership: 'not_verified' } : f.state.response);
  assert.deepEqual(f.signed, [challenge]);
  assert.equal(f.calls.length, 3);
  const base = sample.query.startsWith('holder-') ? 'https://wallet.invalid/prefix/' : 'https://issuer.invalid/service/';
  assert.equal(f.calls[2].url, new URL(didReadPaths[sample.query], base).href);
  assert.ok(f.calls.every((call) => call.redirect === 'error'));
  assert.equal(f.calls[2].headers.accesstoken, 'SECRET_CANARY_token_1');
  assert.equal(f.clients[0].options.shouldRetryOn(401), false);
  assert.ok(!JSON.stringify(result).includes('SECRET_CANARY'));
  if (sample.query === 'holder-download') assert.ok(result.warnings[0].includes('No signature'));
});

test('each invocation creates a new client and token; no external session is accepted', async () => {
  const f = fixture();
  const reads = f.reads();
  await reads.query(samples[0], f.signer);
  await reads.query(samples[0], f.signer);
  assert.equal(f.clients.length, 2);
  assert.notEqual(f.clients[0], f.clients[1]);
  assert.equal(f.calls[5].headers.accesstoken, 'SECRET_CANARY_token_2');
  await assert.rejects(reads.query({ ...samples[0], session: {} }, f.signer), { code: 'DID_INPUT' });
  assert.equal(f.clients.length, 2);
});

test('configuration is snapshotted and rejects missing, domestic or unsafe targets before login', async () => {
  const f = fixture();
  const reads = f.reads();
  f.config.did.platformUrl = 'https://changed.invalid';
  await reads.query(samples[0], f.signer);
  assert.ok(f.calls[0].url.startsWith(config.did.platformUrl));
  for (const changed of [{ ...config, did: undefined }, { ...config, network: { ...config.network, family: 'domestic' } }, { ...config, did: { ...config.did, platformUrl: 'http://unsafe.invalid' } }]) assert.throws(() => new DidReads(changed, f.sdk, f.http), { code: 'CONFIG' });
});

for (const input of [{ query: 'issue' }, { query: 'revoke' }, { query: 'reject' }, { query: 'apply' }, { query: 'createTemplate' }, { ...samples[0], token: 'SECRET_CANARY' }, { ...samples[0], routes: {} }, { query: 'issuer-application-detail' }, { query: 'issuer-templates', pageStart: 0, pageSize: 10 }, { query: 'holder-download', credentialId: 'x', userBid: 'other' }]) test(`invalid DID input stops before SDK creation: ${JSON.stringify(input)}`, async () => {
  const f = fixture();
  await assert.rejects(f.reads().query(input, f.signer), { code: 'DID_INPUT' });
  assert.equal(f.calls.length, 0);
  assert.equal(f.clients.length, 0);
});

test('inconsistent signer stops before any request', async () => {
  const f = fixture();
  await assert.rejects(f.reads().query(samples[0], { ...f.signer, address: encryption.generate().encAddress }), { code: 'DID_IDENTITY' });
  await assert.rejects(f.reads().query(samples[0], { ...f.signer, algorithm: 'SM2' }), { code: 'DID_IDENTITY' });
  assert.equal(f.calls.length, 0);
});

test('missing, negative, ambiguous or failed login review prevents SDK creation and network calls', async () => {
  for (const review of [undefined, () => false, () => 'true', async () => { throw Error('SECRET_CANARY'); }]) {
    const f = fixture();
    f.signer.reviewLogin = review;
    const result = await f.reads().query(samples[1], f.signer);
    assert.equal(result.status, 'failed');
    assert.ok(!JSON.stringify(result).includes('SECRET_CANARY'));
    assert.deepEqual([f.clients, f.calls, f.signed], [[], [], []]);
  }
});

for (const sample of [samples[1], samples[8]]) test('login review matches actual requests: ' + sample.query, async () => {
  const f = fixture();
  f.config.did.routeMode = 'issuer-portal';
  const reviews = [];
  f.signer.reviewLogin = async plan => {
    reviews.push(structuredClone(plan));
    plan.urls.length = 0;
    plan.request.pageSize = 99;
    return true;
  };
  assert.equal((await f.reads().query(sample, f.signer)).status, 'ok');
  assert.deepEqual(reviews, [{ bid: f.signer.address, publicKey: f.signer.publicKey, request: sample, urls: f.calls.map(c => c.url) }]);
  assert.equal(f.calls.at(-1).body.pageSize, sample.pageSize);
  assert.equal(f.clients[0].signer.reviewLogin, undefined);
});

test('portal issuer read exchanges wallet token once and uses only portal token for business', async () => {
  const f = fixture();
  f.config.did.routeMode = 'issuer-portal';
  const result = await f.reads().query(samples[9], f.signer);
  assert.equal(result.status, 'ok');
  assert.equal(f.calls.length, 4);
  assert.equal(f.calls[2].url, 'https://issuer.invalid/service/api/omp/sp/user/login');
  assert.deepEqual(f.calls[2].body, { accessToken: 'SECRET_CANARY_token_1' });
  assert.equal(f.calls[2].headers.accesstoken, undefined);
  assert.equal(f.calls[3].url, 'https://issuer.invalid/service/api/omp/dictionary/query/industry/list');
  assert.equal(f.calls[3].headers.accesstoken, 'SECRET_CANARY_portal_1');
  assert.ok(!JSON.stringify(result).includes('SECRET_CANARY'));
});

test('portal configuration does not send holder requests through issuer token exchange', async () => {
  const f = fixture();
  f.config.did.routeMode = 'issuer-portal';
  assert.equal((await f.reads().query(samples[0], f.signer)).status, 'ok');
  assert.equal(f.calls.length, 3);
  assert.equal(f.calls[2].headers.accesstoken, 'SECRET_CANARY_token_1');
});

for (const randomStr of ['', '0', 'not-hex', 'abc', {}, '0011\n']) test(`malformed challenge cannot reach signer: ${JSON.stringify(randomStr)}`, async () => {
  const f = fixture();
  f.state.randomStr = randomStr;
  assert.equal((await f.reads().query(samples[0], f.signer)).status, 'failed');
  assert.equal(f.signed.length, 0);
  assert.equal(f.calls.length, 1);
});

test('invalid or failed login signature is redacted and never sent', async () => {
  for (const sign of [() => '00', () => { throw new Error('SECRET_CANARY_key'); }]) {
    const f = fixture();
    const result = await f.reads().query(samples[0], { ...f.signer, sign });
    assert.equal(result.status, 'failed');
    assert.ok(!JSON.stringify(result).includes('SECRET_CANARY'));
    assert.equal(f.calls.length, 1);
  }
});

for (const override of [{ errorCode: 401 }, { status: 401 }, { status: 500 }]) test(`business failure has no retry or raw error: ${JSON.stringify(override)}`, async () => {
  const f = fixture();
  Object.assign(f.state, override);
  const result = await f.reads().query(samples[0], f.signer);
  assert.equal(result.status, 'failed');
  assert.equal(f.calls.length, 3);
  assert.equal(f.signed.length, 1);
  assert.ok(!JSON.stringify(result).includes('SECRET_CANARY'));
});

for (const target of ['https://attacker.invalid/server/vc/list', 'https://issuer.invalid/service/server/vc/revocation/submit', 'https://wallet.invalid/prefix/server/credential/owner/list']) test(`SDK cannot call an unapproved or out-of-order target: ${target}`, async () => {
  const f = fixture();
  const create = f.sdk.createVcOperations;
  f.sdk.createVcOperations = () => {
    const vc = create();
    const platformCreate = vc.platform.create;
    vc.platform.create = (options) => {
      const platform = platformCreate(options);
      platform.login = () => options.fetcher(target, { method: 'POST', body: '{}' });
      return platform;
    };
    return vc;
  };
  assert.equal((await f.reads().query(samples[0], f.signer)).status, 'failed');
  assert.equal(f.calls.length, 0);
});

test('saved internal signer/fetcher cannot be reused after a completed read', async () => {
  const f = fixture();
  await f.reads().query(samples[0], f.signer);
  await assert.rejects(f.clients[0].signer.sign(challenge), { code: 'DID_CHALLENGE' });
  await assert.rejects(f.clients[0].options.fetcher(f.calls[0].url, { method: 'POST', body: JSON.stringify({ bid: f.signer.address }) }), { code: 'DID_TARGET' });
  assert.equal(f.calls.length, 3);
});

for (const routeMode of ['standard', 'issuer-portal']) test(`DID ${routeMode} filters echoed session tokens from result keys and values`, async () => {
  const f = fixture();
  f.config.did.routeMode = routeMode;
  f.state.response = { SECRET_CANARY_token_1: ['prefix SECRET_CANARY_token_1 suffix', { token: 'SECRET_CANARY_portal_1' }], ordinary: 'unchanged' };
  const result = await f.reads().query(samples[9], f.signer);
  assert.equal(result.status, 'ok');
  assert.equal(result.data.result.ordinary, 'unchanged');
  const output = JSON.stringify(result);
  assert.ok(!output.includes('SECRET_CANARY_token_1'));
  if (routeMode === 'issuer-portal') assert.ok(!output.includes('SECRET_CANARY_portal_1'));
  assert.ok(output.includes('[REDACTED]'));
});

for (const routeMode of ['standard', 'issuer-portal']) test(`DID ${routeMode} rejects substituted SDK session token before business request`, async () => {
  const f = fixture();
  f.config.did.routeMode = routeMode;
  const create = f.sdk.createVcOperations;
  f.sdk.createVcOperations = () => {
    const vc = create();
    const platformCreate = vc.platform.create;
    vc.platform.create = (options) => {
      const platform = platformCreate(options);
      const method = routeMode === 'standard' ? 'login' : 'loginAsIssuerPortal';
      const login = platform[method];
      platform[method] = async function (input) {
        const session = await login.call(this, input);
        this.token = 'SECRET_CANARY_substituted';
        return { ...session, accessToken: this.token };
      };
      return platform;
    };
    return vc;
  };
  const result = await f.reads().query(samples[9], f.signer);
  assert.equal(result.status, 'failed');
  assert.equal(f.calls.length, routeMode === 'standard' ? 2 : 3);
  assert.ok(!JSON.stringify(result).includes('SECRET_CANARY'));
  await assert.rejects(f.clients[0].signer.sign(challenge), { code: 'DID_CHALLENGE' });
  await assert.rejects(f.clients[0].options.fetcher(f.calls[0].url, { method: 'POST', body: JSON.stringify({ bid: f.signer.address }) }), { code: 'DID_TARGET' });
});
for (const status of ['2', '3']) test('compare normalized application status ' + status, async () => {
  const f = fixture();
  const applyNo = 'application';
  f.state.response = { page: { pageStart: 1, pageSize: 2, pageTotal: 1 }, dataList: [{ applyNo, status, credentialBid: 'credential', type: 1 }] };
  f.state.normalized = { status: '2', credentialId: 'credential', type: 1 };
  const result = await f.reads().query({ query: 'holder-application-status', applyNo }, f.signer);
  if (status === '2') assert.deepEqual(result.data.result, { ...f.state.normalized, ownership: 'not_verified' });
  else assert.equal(result.status, 'failed');
});

for (const mode of ['wrong', 'duplicate', 'total', 'status', 'credential', 'identity']) test('application response rejects ' + mode, async () => {
  const f = fixture();
  const row = { applyNo: mode === 'wrong' ? 'other' : 'application', status: mode === 'status' ? 4 : 1 };
  if (mode === 'identity') row.userBid = 'other';
  if (mode === 'credential') row.credentialBid = 'other';
  f.state.response = { page: { pageStart: 1, pageSize: 2, pageTotal: mode === 'total' ? 2 : 1 }, dataList: mode === 'duplicate' ? [row, row] : [row] };
  const result = await f.reads().query({ query: 'holder-application-status', applyNo: 'application' }, f.signer);
  assert.equal(f.calls.length, 3);
  assert.equal(result.status, 'failed');
});

for (const sample of samples) test('all DID read queries redact remote failure details: ' + sample.query, async () => {
  const f = fixture();
  f.state.errorCode = 1211;
  f.state.response = { secret: 'SECRET_CANARY_remote_detail' };
  const result = await f.reads().query(sample, f.signer);
  assert.equal(result.status, 'failed');
  assert.equal(f.calls.length, 3);
  assert.ok(!JSON.stringify(result).includes('SECRET_CANARY'));
});

test('issuer application detail preserves a non-authorizing warning on matching response', async () => {
  const f = fixture();
  f.state.response = { issuerBid: f.signer.address, applyNo: 'application', credentialBid: 'credential', status: 1 };
  const result = await f.reads().query({ query: 'issuer-application-detail', applyNo: 'application', credentialBid: 'credential' }, f.signer);
  assert.equal(result.status, 'ok');
  assert.deepEqual(result.data.result, f.state.response);
  assert.match(result.warnings[0], /not verified/i);
  assert.match(result.warnings[0], /authorize issuance or rejection/i);
});
