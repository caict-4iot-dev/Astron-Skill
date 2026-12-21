import { checkDownloadedCredential } from './credential.js';
import { isDeepStrictEqual } from 'node:util';
import { z } from 'zod';
import encryption from '@caict-bif/bif-encryption';
import { configSchema, type Config } from './config.js';
import { assert, object, type Result } from './core.js';
import { endpoint, Http, type Transport } from './http.js';
import { publicIdentity, validateAddress, verifySignature } from './offline.js';
import { redactSecrets } from './redact.js';
import { signKeystoreDidChallenge } from './keystore.js';

export type DidSigner = {
  readonly address: string;
  readonly publicKey: string;
  readonly algorithm: 'ED25519' | 'SM2';
  sign(messageHex: string): string | Promise<string>;
};
export type DidLoginReview = (plan: { bid: string; publicKey: string; request: unknown; urls: string[] }) => boolean | Promise<boolean>;

export function createDidKeystoreSigner(input: {
  keystore: unknown;
  password: string;
  publicKey: string;
  address: string;
  algorithm: 'ED25519' | 'SM2';
  reviewLogin: DidLoginReview;
}): DidSigner & { reviewLogin: DidLoginReview } {
  return {
    address: input.address,
    publicKey: input.publicKey,
    algorithm: input.algorithm,
    reviewLogin: input.reviewLogin,
    sign: (challenge) => signKeystoreDidChallenge(input.keystore, input.password, input.publicKey, challenge)
  };
}
type Session = { readonly bid: string; readonly publicKey: string; readonly accessToken: string };
type Platform = {
  login(input: { bid: string; signer: DidSigner }): Promise<Session>;
  loginAsIssuerPortal(input: { bid: string; signer: DidSigner }): Promise<Session>;
};
type Page = { pageStart: number; pageSize: number };
type Holder = {
  getTemplate(session: Session, input: { templateId: string; lang?: string }): Promise<unknown>;
  listRecommendedCredentials(session: Session, input: Page): Promise<unknown>;
  listCredentials(session: Session, input: { pageStart?: number; pageSize?: number; issuerBid?: string; status?: readonly string[] }): Promise<unknown>;
  listPendingApplications(session: Session, input: Page): Promise<unknown>;
  getApplicationStatus(session: Session, applyNo: string): Promise<unknown>;
  downloadCredential(session: Session, input: { credentialId: string }): Promise<unknown>;
};
type Issuer = {
  listApplications(session: Session, input: Page & { status?: readonly number[]; applyNo?: string; userBid?: string }): Promise<unknown>;
  getApplicationDetail(session: Session, input: { applyNo?: string; credentialBid?: string; lang?: string }): Promise<unknown>;
  listTemplates(session: Session, input: Page & { auditStatus?: number; templateName?: string }): Promise<unknown>;
  listIndustries(session: Session): Promise<unknown>;
  listCategories(session: Session): Promise<unknown>;
};

// Public SDK factories are injected until redistribution/license review is complete.
export type DidSdk = {
  configureBidSdk(urls: { vcPlatformUrl: string; vcCredentialUrl: string; vcRevocationUrl?: string }): unknown;
  createVcOperations(): {
    platform: { create(options: { fetcher: Transport; timeoutMs: number; shouldRetryOn(code: number): boolean; routes?: Readonly<Record<string, string>> }): Platform };
    holder: { create(platform: Platform): Holder };
    issuer: { create(platform: Platform): Issuer };
  };
};

const id = z.string().trim().min(1);
const bid = id.refine(validateAddress, 'Expected a valid BID.');
const page = { pageStart: z.number().int().safe().positive(), pageSize: z.number().int().safe().positive() };
const queries = z.discriminatedUnion('query', [
  z.object({ query: z.literal('holder-template'), templateId: id, lang: id.optional() }).strict(),
  z.object({ query: z.literal('holder-recommended'), ...page }).strict(),
  z.object({ query: z.literal('holder-credentials'), ...page, issuerBid: bid.optional(), status: z.array(id).optional() }).strict(),
  z.object({ query: z.literal('holder-pending'), ...page }).strict(),
  z.object({ query: z.literal('holder-application-status'), applyNo: id }).strict(),
  z.object({ query: z.literal('holder-download'), credentialId: id }).strict(),
  z.object({ query: z.literal('issuer-applications'), ...page, status: z.array(z.union([z.literal(1), z.literal(2), z.literal(3)])).optional(), applyNo: id.optional(), userBid: bid.optional() }).strict(),
  z.object({ query: z.literal('issuer-application-detail'), applyNo: id.optional(), credentialBid: id.optional(), lang: id.optional() }).strict(),
  z.object({ query: z.literal('issuer-templates'), ...page, auditStatus: z.union([z.literal(0), z.literal(1), z.literal(2)]).optional(), templateName: id.optional() }).strict(),
  z.object({ query: z.literal('issuer-industries') }).strict(),
  z.object({ query: z.literal('issuer-categories') }).strict()
]);

export const didReadPaths = {
  'holder-template': 'server/credential/template/detail',
  'holder-recommended': 'server/credential/recommend/list',
  'holder-credentials': 'server/credential/owner/list',
  'holder-pending': 'server/credential/my/pending/list',
  'holder-application-status': 'server/credential/owner/list',
  'holder-download': 'server/credential/download',
  'issuer-applications': 'server/vc/list',
  'issuer-application-detail': 'server/vc/detail',
  'issuer-templates': 'server/vc/manage/template/list',
  'issuer-industries': 'server/vc/industry/list',
  'issuer-categories': 'server/vc/category/list'
} as const;

const portalRoutes = {
  applyList: 'api/omp/credential/list',
  applyDetail: 'api/omp/credential/detail',
  templateManageList: 'api/omp/credential/template/list',
  industryList: 'api/omp/dictionary/query/industry/list',
  categoryList: 'api/omp/credential/category/list'
} as const;
const portalReadPaths = {
  'issuer-applications': portalRoutes.applyList,
  'issuer-application-detail': portalRoutes.applyDetail,
  'issuer-templates': portalRoutes.templateManageList,
  'issuer-industries': portalRoutes.industryList,
  'issuer-categories': portalRoutes.categoryList
} as const;

export class DidReads {
  private readonly config: Config;

  constructor(config: Config, private readonly sdk: DidSdk, private readonly http = new Http()) {
    const parsed = configSchema.safeParse(config);
    assert(parsed.success && parsed.data.did, 'CONFIG', 'A confirmed international DID deployment is required.');
    this.config = parsed.data;
  }

  // Internal adapter only: a callback is not a validated trusted terminal or user authorization.
  async query(value: unknown, signer: DidSigner & {
    reviewLogin(plan: { bid: string; publicKey: string; request: unknown; urls: string[] }): boolean | Promise<boolean>;
  }): Promise<Result> {
    const parsed = queries.safeParse(value);
    assert(parsed.success, 'DID_INPUT', 'Use a supported DID read query and its documented fields. Writes, secrets and session overrides are not accepted.');
    const { query, ...input } = parsed.data;
    assert(query !== 'issuer-application-detail' || ('applyNo' in input && input.applyNo !== undefined) || ('credentialBid' in input && input.credentialBid !== undefined), 'DID_INPUT', 'Application detail requires applyNo or credentialBid.');
    const did = this.config.did!;
    const portal = did.routeMode === 'issuer-portal' && query in portalReadPaths;
    const identity = publicIdentity(signer.publicKey);
    const algorithm = encryption.getCryptoTypeFromPubKey(signer.publicKey);
    assert(identity.address === signer.address && ((signer.algorithm === 'ED25519' && algorithm === encryption.CRYPTO_ED25519) || (signer.algorithm === 'SM2' && algorithm === encryption.CRYPTO_SM2)), 'DID_IDENTITY', 'Signer public key, algorithm and BID must identify the same supported identity.');
    const address = identity.address;
    const expectedBody: Record<string, unknown> = structuredClone(input);
    switch (query) {
      case 'holder-recommended': expectedBody.type = '2'; break;
      case 'holder-pending': expectedBody.applyerBid = address; break;
      case 'holder-application-status': Object.assign(expectedBody, { pageStart: 1, pageSize: 2 }); break;
      case 'holder-download': expectedBody.userBid = address; break;
      case 'issuer-applications':
      case 'issuer-templates': expectedBody.issuerBid = address; break;
    }
    const publicKey = identity.publicKey;
    const randomUrl = endpoint(did.platformUrl, 'server/bid/auth/random').href;
    const authUrl = endpoint(did.platformUrl, 'server/bid/auth').href;
    const readPath = portal ? portalReadPaths[query as keyof typeof portalReadPaths] : didReadPaths[query];
    const readUrl = endpoint(query.startsWith('holder-') ? did.platformUrl : did.credentialUrl, readPath).href;
    const calls = [randomUrl, authUrl, ...(portal ? [endpoint(did.credentialUrl, 'api/omp/sp/user/login').href] : []), readUrl];
    let call = 0;
    let challenge: string | undefined;
    let application: { status: string; credentialId?: string; type?: number } | undefined;
    let signature: string | undefined;
    let signing = false;
    let active = true;
    let walletToken: string | undefined;
    let authenticatedToken: string | undefined;
    const guardedSigner: DidSigner = {
      address, publicKey, algorithm: signer.algorithm,
      sign: async (hex) => {
        assert(active && call === 1 && challenge !== undefined && hex === challenge && !signing, 'DID_CHALLENGE', 'Only this flow\'s single login challenge may be signed.');
        signing = true;
        const signed = await signer.sign(hex);
        assert(active && verifySignature(hex, signed, publicKey), 'DID_SIGNATURE', 'Login signature does not cover the exact challenge.');
        signature = signed;
        return signed;
      }
    };
    const fetcher: Transport = async (target, options) => {
      const url = target instanceof Request ? target.url : String(target);
      assert(active && url === calls[call] && options?.method === 'POST' && typeof options.body === 'string', 'DID_TARGET', 'DID request must match this flow\'s exact approved sequence and target.');
      const body = object(JSON.parse(options.body) as unknown);
      const headers = new Headers(options.headers);
      assert([...headers.keys()].every((key) => key === 'content-type' || key === 'accesstoken'), 'DID_HEADERS', 'Unexpected DID request headers.');
      if (call === 0) assert(Object.keys(body).length === 1 && body.bid === address && !headers.has('accessToken'), 'DID_AUTH', 'Challenge request does not match this identity.');
      if (call === 1) assert(signature !== undefined && Object.keys(body).length === 3 && body.randomStr === challenge && body.signBlob === signature && body.publicKey === publicKey && !headers.has('accessToken'), 'DID_AUTH', 'Login does not match the reviewed challenge and signer.');
      if (portal && call === 2) assert(walletToken !== undefined && Object.keys(body).length === 1 && body.accessToken === walletToken && !headers.has('accessToken'), 'DID_SESSION', 'Portal exchange must use only this flow\'s wallet token.');
      if (call === calls.length - 1) assert(headers.get('accessToken') === token && token !== undefined, 'DID_SESSION', 'Query must use this flow\'s own login token.');
      if (call === calls.length - 1) assert(isDeepStrictEqual(body, expectedBody), 'DID_BODY', 'Query body does not match the reviewed request and identity.');
      const step = call++;
      const response = await this.http.request(new URL(url), 'POST', body, Object.fromEntries(headers));
      if (step === calls.length - 1 && parsed.data.query === 'holder-application-status') {
        // The SDK drops applyNo when normalizing the owner list.
        const envelope = z.object({ errorCode: z.literal(0), data: z.object({
          page: z.object({ pageTotal: z.literal(1), pageStart: z.int(), pageSize: z.int() }),
          dataList: z.tuple([z.object({
            applyNo: z.literal(parsed.data.applyNo), status: z.literal([1, 2, 3, '1', '2', '3']),
            credentialBid: z.string().min(1).nullish(), type: z.int().optional(), userBid: z.literal(address).optional()
          })])
        }) }).parse(await response.clone().json());
        const [row] = envelope.data.dataList;
        application = { status: String(row.status), ...(row.credentialBid ? { credentialId: row.credentialBid } : {}),
          ...(row.type === undefined ? {} : { type: row.type }) };
      }
      if (step === 0) {
        const result = object(await response.clone().json());
        const data = object(result.data);
        assert(result.errorCode === 0 && typeof data.randomStr === 'string' && /^(?:[a-fA-F0-9]{2})+$/.test(data.randomStr), 'DID_CHALLENGE', 'Expected a successful challenge response containing complete hexadecimal bytes.');
        challenge = data.randomStr;
      }
      if (step === 1 || (portal && step === 2)) {
        const result = object(await response.clone().json());
        const data = object(result.data);
        assert(result.errorCode === 0 && typeof data.accessToken === 'string' && data.accessToken.length > 0, 'DID_SESSION', 'Authentication did not return a valid session token.');
        if (portal && step === 1) walletToken = data.accessToken;
        else authenticatedToken = data.accessToken;
      }
      return response;
    };
    let token: string | undefined;
    try {
      if (await signer.reviewLogin({ bid: address, publicKey, request: structuredClone(parsed.data), urls: [...calls] }) !== true) {
        return { status: 'failed', error: { code: 'DID_DECLINED', message: 'Login was not approved. No request was sent.' } };
      }
      // Configuration and construction are synchronous; each client snapshots these URLs.
      this.sdk.configureBidSdk({ vcPlatformUrl: did.platformUrl, vcCredentialUrl: did.credentialUrl,
        ...(did.revocationUrl ? { vcRevocationUrl: did.revocationUrl } : {}) });
      const vc = this.sdk.createVcOperations();
      const platform = vc.platform.create({ fetcher, timeoutMs: 15000, shouldRetryOn: () => false, ...(portal ? { routes: portalRoutes } : {}) });
      const login = { bid: address, signer: guardedSigner };
      const session = portal ? await platform.loginAsIssuerPortal(login) : await platform.login(login);
      assert(call === calls.length - 1 && session.bid === address && session.publicKey === publicKey && authenticatedToken !== undefined && session.accessToken === authenticatedToken, 'DID_SESSION', 'Login returned an inconsistent identity or token.');
      token = session.accessToken;
      let result: unknown;
      // Pass parsed fields only; no user-supplied session, routes or generic post method.
      switch (parsed.data.query) {
        case 'holder-template': result = await vc.holder.create(platform).getTemplate(session, parsed.data); break;
        case 'holder-recommended': result = await vc.holder.create(platform).listRecommendedCredentials(session, parsed.data); break;
        case 'holder-credentials': result = await vc.holder.create(platform).listCredentials(session, parsed.data); break;
        case 'holder-pending': result = await vc.holder.create(platform).listPendingApplications(session, parsed.data); break;
        case 'holder-application-status': result = await vc.holder.create(platform).getApplicationStatus(session, parsed.data.applyNo); break;
        case 'holder-download': result = await vc.holder.create(platform).downloadCredential(session, parsed.data); break;
        case 'issuer-applications': result = await vc.issuer.create(platform).listApplications(session, parsed.data); break;
        case 'issuer-application-detail': result = await vc.issuer.create(platform).getApplicationDetail(session, parsed.data); break;
        case 'issuer-templates': result = await vc.issuer.create(platform).listTemplates(session, parsed.data); break;
        case 'issuer-industries': result = await vc.issuer.create(platform).listIndustries(session); break;
        case 'issuer-categories': result = await vc.issuer.create(platform).listCategories(session); break;
      }
      assert(Number(call) === calls.length, 'DID_RESPONSE', 'Query did not complete the expected request sequence.');
      if (parsed.data.query === 'holder-download') checkDownloadedCredential(result, parsed.data.credentialId, address);
      if (parsed.data.query === 'issuer-application-detail') {
        const detail = object(result);
        const expected = { issuerBid: address, applyNo: parsed.data.applyNo, credentialBid: parsed.data.credentialBid };
        for (const [key, value] of Object.entries(expected)) {
          assert(value === undefined || !(key in detail) || detail[key] === value, 'DID_RESPONSE', 'Application detail conflicts with the reviewed query.');
        }
        return { status: 'ok', data: { query, bid: address, result: redactSecrets(detail, [token, ...(walletToken ? [walletToken] : [])]) },
          warnings: ['Issuer association is not verified. Do not use this response to authorize issuance or rejection.'] };
      }
      if (query === 'holder-application-status') {
        assert(application !== undefined && isDeepStrictEqual(result, application), 'DID_RESPONSE', 'Application status does not match the platform response.');
        result = { ...application, ownership: 'not_verified' };
      }
      return { status: 'ok', data: { query, bid: address, result: redactSecrets(result, [token, walletToken].filter((item): item is string => item !== undefined)) }, ...(query === 'holder-download' ? { warnings: ['Downloaded credential is private business data. No signature, issuer trust, expiry, holder possession or revocation verification was performed.'] } : {}) };
    } catch {
      return { status: 'failed', error: { code: 'DID_READ', message: 'DID read or login failed. No remote error details or credentials were emitted, and no retry was attempted.' } };
    } finally { active = false; token = undefined; walletToken = undefined; authenticatedToken = undefined; challenge = undefined; signature = undefined; }
  }
}
