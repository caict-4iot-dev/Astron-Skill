import { z } from 'zod';
import { assert, object, ToolError } from './core.js';
const DEFAULT_VC_ROUTES = {
    authRandom: 'server/bid/auth/random',
    auth: 'server/bid/auth',
    assert: 'server/credential/assert',
    apply: 'server/credential/apply',
    recommendList: 'server/credential/recommend/list',
    templateDetail: 'server/credential/template/detail',
    download: 'server/credential/download',
    ownerList: 'server/credential/owner/list',
    myPendingList: 'server/credential/my/pending/list',
    issueBlob: 'server/vc/issue/audit/blob',
    issueSubmit: 'server/vc/issue/audit/submit',
    issueDisApprove: 'server/vc/audit/disApprove',
    applyList: 'server/vc/list',
    applyDetail: 'server/vc/detail',
    revocationBlob: 'server/vc/revocation/blob',
    revocationSubmit: 'server/vc/revocation/submit',
    templateCreateBlob: 'server/vc/create/template/blob',
    templateCreateSubmit: 'server/vc/create/template/submit',
    templateManageList: 'server/vc/manage/template/list',
    industryList: 'server/vc/industry/list',
    categoryList: 'server/vc/category/list'
};
const ISSUER_PORTAL_TOKEN_EXCHANGE_ROUTE = 'api/omp/sp/user/login';
const CREDENTIAL_ROUTES = new Set([
    'issueBlob',
    'issueSubmit',
    'issueDisApprove',
    'applyList',
    'applyDetail',
    'revocationBlob',
    'revocationSubmit',
    'templateCreateBlob',
    'templateCreateSubmit',
    'templateManageList',
    'industryList',
    'categoryList'
]);
const envelopeSchema = z.object({
    errorCode: z.number().int(),
    message: z.string().optional(),
    data: z.unknown().optional()
});
const applyResponseSchema = z.object({ applyNo: z.string().min(1) });
const ownerListSchema = z.object({
    page: z.object({
        pageStart: z.number().int(),
        pageSize: z.number().int(),
        pageTotal: z.number().int().nonnegative()
    }),
    dataList: z.array(z.object({
        applyNo: z.string().min(1),
        status: z.union([z.literal(1), z.literal(2), z.literal(3), z.literal('1'), z.literal('2'), z.literal('3')]).transform(String),
        credentialBid: z.string().min(1).nullish().transform((value) => value ?? undefined),
        type: z.number().int().optional()
    }))
});
const downloadedCredentialSchema = z.object({
    jws: z.string().min(1),
    vc: z.string().nullish(),
    issueBid: z.string().min(1),
    issueName: z.string().min(1)
});
const issueBlobSchema = z.object({
    payload: z.string().min(1),
    payloadId: z.string().min(1),
    bcTxBlob: z.string().min(1)
});
const revocationBlobSchema = z.object({
    blobId: z.string().min(1),
    blob: z.string().min(1),
    txHash: z.string().nullish().transform((value) => value ?? undefined)
});
const templateCreateBlobSchema = z.object({
    blobId: z.string().min(1),
    blob: z.string().min(1),
    txHash: z.string().nullish().transform((value) => value ?? undefined)
});
const templateCreateSubmitSchema = z.object({ templateBid: z.string().min(1) });
function parseBaseUrl(value) {
    return new URL(value.endsWith('/') ? value : `${value}/`);
}
function signingMessageHex(value) {
    return /^[0-9a-fA-F]+$/u.test(value) && value.length % 2 === 0
        ? value
        : Buffer.from(value, 'utf8').toString('hex');
}
function decodeHexIfHex(value) {
    if (value.includes('.') || !/^[0-9a-fA-F]+$/u.test(value) || value.length % 2 !== 0)
        return value;
    const decoded = Buffer.from(value, 'hex').toString('utf8');
    return decoded.includes('.') ? decoded : value;
}
function validateJwsHeaderAlgorithm(signingInput) {
    const dot = signingInput.indexOf('.');
    assert(dot > 0, 'DID_BLOB', 'Expected a JWS signing input with header and payload.');
    const header = object(JSON.parse(Buffer.from(signingInput.slice(0, dot), 'base64url').toString('utf8')));
    const rawAlg = typeof header.alg === 'string' ? header.alg.trim().toUpperCase() : '';
    if (rawAlg === '' || rawAlg === 'SM2')
        return 'SM2';
    if (rawAlg === 'ED25519')
        return 'ED25519';
    throw new ToolError('DID_BLOB', 'Unsupported JWS header algorithm.');
}
function requireIssuerSigner(session, issuer) {
    assert(issuer.signer.address === issuer.bid, 'DID_IDENTITY', 'Issuer signer address must match issuer BID.');
    assert(session.bid === issuer.bid, 'DID_IDENTITY', 'Issuer signer address must match login session BID.');
    return issuer.signer;
}
class NativeVcPlatform {
    baseUrl;
    credentialBaseUrl;
    routes;
    fetcher;
    timeoutMs;
    session;
    constructor(urls, options) {
        this.baseUrl = parseBaseUrl(urls.vcPlatformUrl);
        this.credentialBaseUrl = parseBaseUrl(urls.vcCredentialUrl);
        this.routes = { ...DEFAULT_VC_ROUTES, ...(options.routes ?? {}) };
        this.fetcher = options.fetcher;
        this.timeoutMs = options.timeoutMs;
    }
    async login(input) {
        assert(input.signer.address === input.bid, 'DID_IDENTITY', 'Login signer address must match BID.');
        const randomData = object(await this.postRaw(this.routes.authRandom, { bid: input.bid }, false, this.baseUrl));
        const randomStr = randomData.randomStr;
        assert(typeof randomStr === 'string' && randomStr.length > 0, 'DID_CHALLENGE', 'Challenge response missing randomStr.');
        const signBlob = await input.signer.sign(randomStr);
        const authData = object(await this.postRaw(this.routes.auth, {
            randomStr,
            signBlob,
            publicKey: input.signer.publicKey
        }, false, this.baseUrl));
        const accessToken = authData.accessToken;
        assert(typeof accessToken === 'string' && accessToken.length > 0, 'DID_SESSION', 'Auth response missing accessToken.');
        const session = { bid: input.bid, publicKey: input.signer.publicKey, accessToken };
        this.session = session;
        return session;
    }
    async loginAsIssuerPortal(input) {
        const walletSession = await this.login(input);
        const exchangeData = object(await this.postRaw(ISSUER_PORTAL_TOKEN_EXCHANGE_ROUTE, { accessToken: walletSession.accessToken }, false, this.credentialBaseUrl));
        const accessToken = exchangeData.accessToken;
        assert(typeof accessToken === 'string' && accessToken.length > 0, 'DID_SESSION', 'Issuer portal login missing accessToken.');
        const session = { bid: input.bid, publicKey: input.signer.publicKey, accessToken };
        this.session = session;
        return session;
    }
    async post(route, body, sessionRequired) {
        const base = CREDENTIAL_ROUTES.has(route) ? this.credentialBaseUrl : this.baseUrl;
        return this.postRaw(this.routes[route], body, sessionRequired, base);
    }
    async postRaw(path, body, sessionRequired, baseUrl) {
        if (sessionRequired)
            assert(this.session !== undefined, 'DID_SESSION', 'DID login session is required.');
        const url = new URL(path, baseUrl);
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), this.timeoutMs);
        try {
            const response = await this.fetcher(url, {
                method: 'POST',
                headers: {
                    'content-type': 'application/json',
                    ...(sessionRequired && this.session ? { accessToken: this.session.accessToken } : {})
                },
                body: JSON.stringify(body),
                signal: controller.signal
            });
            if (!response.ok)
                throw new ToolError('DID_HTTP', `DID platform returned HTTP ${response.status}.`);
            const envelope = envelopeSchema.safeParse(await response.json());
            assert(envelope.success, 'DID_RESPONSE', 'DID platform returned an invalid response envelope.');
            if (envelope.data.errorCode !== 0) {
                throw new ToolError('DID_PLATFORM', envelope.data.message || `DID platform returned errorCode ${envelope.data.errorCode}.`);
            }
            return envelope.data.data;
        }
        finally {
            clearTimeout(timer);
        }
    }
}
// Self-contained Astron VC protocol adapter implementing DidSdk and DidWriteSdk without external SDK dependencies.
export function createNativeDidSdk() {
    let configured;
    return {
        configureBidSdk(urls) {
            configured = { ...urls };
            return configured;
        },
        createVcOperations() {
            assert(configured !== undefined, 'CONFIG', 'DID platform URLs must be configured before creating VC operations.');
            const snapshot = configured;
            return {
                platform: {
                    create: (options) => new NativeVcPlatform(snapshot, options)
                },
                holder: {
                    create: (platform) => {
                        const client = platform;
                        return {
                            getTemplate: async (_session, input) => client.post('templateDetail', {
                                templateId: input.templateId,
                                ...(input.lang === undefined ? {} : { lang: input.lang })
                            }, true),
                            listRecommendedCredentials: async (_session, input) => client.post('recommendList', {
                                type: '2',
                                pageStart: input.pageStart,
                                pageSize: input.pageSize
                            }, true),
                            listCredentials: async (_session, input) => client.post('ownerList', {
                                ...(input.issuerBid === undefined ? {} : { issuerBid: input.issuerBid }),
                                ...(input.status === undefined ? {} : { status: input.status }),
                                ...(input.pageStart === undefined ? {} : { pageStart: input.pageStart }),
                                ...(input.pageSize === undefined ? {} : { pageSize: input.pageSize })
                            }, true),
                            listPendingApplications: async (session, input) => client.post('myPendingList', {
                                applyerBid: session.bid,
                                pageStart: input.pageStart,
                                pageSize: input.pageSize
                            }, true),
                            getApplicationStatus: async (_session, applyNo) => {
                                const response = ownerListSchema.parse(await client.post('ownerList', {
                                    applyNo,
                                    pageStart: 1,
                                    pageSize: 2
                                }, true));
                                const matches = response.dataList.filter((item) => item.applyNo === applyNo);
                                assert(response.page.pageTotal === 1 && matches.length === 1, 'DID_RESPONSE', 'Application status must return a single matching application.');
                                const [row] = matches;
                                return {
                                    status: row.status,
                                    ...(row.credentialBid === undefined ? {} : { credentialId: row.credentialBid }),
                                    ...(row.type === undefined ? {} : { type: row.type })
                                };
                            },
                            downloadCredential: async (session, input) => downloadedCredentialSchema.parse(await client.post('download', {
                                credentialId: input.credentialId,
                                userBid: session.bid
                            }, true)),
                            assertApplication: async (session, input) => {
                                await client.post('assert', {
                                    templateId: input.templateId,
                                    bid: session.bid,
                                    ...(input.hold === undefined ? {} : { hold: input.hold })
                                }, true);
                            },
                            applyCredential: async (session, input) => {
                                const content = input.rawContent ?? JSON.stringify(input.subject ?? {});
                                const response = applyResponseSchema.parse(await client.post('apply', {
                                    content,
                                    templateId: input.templateId,
                                    bid: session.bid,
                                    publicKey: session.publicKey,
                                    ...(input.hold === undefined ? {} : { hold: input.hold })
                                }, true));
                                return response.applyNo;
                            }
                        };
                    }
                },
                issuer: {
                    create: (platform) => {
                        const client = platform;
                        return {
                            listApplications: async (session, input) => client.post('applyList', {
                                ...(input.status === undefined ? {} : { status: [...input.status] }),
                                ...(input.applyNo === undefined ? {} : { applyNo: input.applyNo }),
                                ...(input.userBid === undefined ? {} : { userBid: input.userBid }),
                                issuerBid: session.bid,
                                pageStart: input.pageStart,
                                pageSize: input.pageSize
                            }, true),
                            getApplicationDetail: async (_session, input) => {
                                assert(input.applyNo !== undefined || input.credentialBid !== undefined, 'DID_INPUT', 'Application detail requires applyNo or credentialBid.');
                                return client.post('applyDetail', {
                                    ...(input.applyNo === undefined ? {} : { applyNo: input.applyNo }),
                                    ...(input.credentialBid === undefined ? {} : { credentialBid: input.credentialBid }),
                                    ...(input.lang === undefined ? {} : { lang: input.lang })
                                }, true);
                            },
                            listTemplates: async (session, input) => client.post('templateManageList', {
                                issuerBid: session.bid,
                                ...(input.auditStatus === undefined ? {} : { auditStatus: input.auditStatus }),
                                ...(input.templateName === undefined ? {} : { templateName: input.templateName }),
                                pageStart: input.pageStart,
                                pageSize: input.pageSize
                            }, true),
                            listIndustries: async () => client.post('industryList', {}, true),
                            listCategories: async () => client.post('categoryList', {}, true),
                            createTemplate: async (session, input) => {
                                const signer = requireIssuerSigner(session, input.issuer);
                                const blob = templateCreateBlobSchema.parse(await client.post('templateCreateBlob', {
                                    name: input.name,
                                    industryId: input.industryId,
                                    categoryId: input.categoryId,
                                    version: input.version,
                                    data: input.data,
                                    userType: input.userType,
                                    issuerBid: input.issuer.bid,
                                    ...(input.remark === undefined ? {} : { remark: input.remark })
                                }, true));
                                const submitted = templateCreateSubmitSchema.parse(await client.post('templateCreateSubmit', {
                                    blobId: blob.blobId,
                                    signBlob: await signer.sign(signingMessageHex(blob.blob)),
                                    publicKey: signer.publicKey
                                }, true));
                                return { templateBid: submitted.templateBid };
                            },
                            issue: async (session, input) => {
                                const signer = requireIssuerSigner(session, input.issuer);
                                const blob = issueBlobSchema.parse(await client.post('issueBlob', {
                                    applyNo: input.applyNo,
                                    status: input.status,
                                    auditBid: input.issuer.bid,
                                    ...(input.isSel === undefined ? {} : { isSel: input.isSel }),
                                    ...(input.reason === undefined ? {} : { reason: input.reason }),
                                    alg: signer.algorithm,
                                    ...(input.auditContent === undefined ? {} : { auditContent: input.auditContent })
                                }, true));
                                const payload = decodeHexIfHex(blob.payload);
                                validateJwsHeaderAlgorithm(payload);
                                const submitResult = object(await client.post('issueSubmit', {
                                    auditBid: input.issuer.bid,
                                    payloadId: blob.payloadId,
                                    signPayload: await signer.sign(signingMessageHex(payload)),
                                    signBcTxBlob: await signer.sign(signingMessageHex(blob.bcTxBlob)),
                                    publicKey: signer.publicKey
                                }, true));
                                const certBid = submitResult.certBid;
                                return {
                                    payloadId: blob.payloadId,
                                    ...(typeof certBid === 'string' && certBid.length > 0 ? { credentialId: certBid } : {}),
                                    payload,
                                    bcTxBlob: blob.bcTxBlob,
                                    submitResult
                                };
                            },
                            reject: async (session, input) => {
                                const signer = requireIssuerSigner(session, input.issuer);
                                await client.post('issueDisApprove', {
                                    applyNo: input.applyNo,
                                    status: 3,
                                    auditBid: input.issuer.bid,
                                    alg: signer.algorithm,
                                    ...(input.reason === undefined ? {} : { reason: input.reason })
                                }, true);
                            },
                            revoke: async (session, input) => {
                                const signer = requireIssuerSigner(session, input.issuer);
                                const blob = revocationBlobSchema.parse(await client.post('revocationBlob', {
                                    auditBid: input.issuer.bid,
                                    credentialBid: input.credentialBid,
                                    ...(input.auditNodeAddress === undefined ? {} : { auditNodeAddress: input.auditNodeAddress }),
                                    ...(input.remark === undefined ? {} : { remark: input.remark })
                                }, true));
                                await client.post('revocationSubmit', {
                                    blobId: blob.blobId,
                                    signBlob: await signer.sign(signingMessageHex(blob.blob)),
                                    publicKey: signer.publicKey
                                }, true);
                            }
                        };
                    }
                }
            };
        }
    };
}
