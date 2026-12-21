import { createHash, randomUUID } from 'node:crypto';
import { open, readFile, rename, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { z } from 'zod';
import encryption from '@caict-bif/bif-encryption';
import { configSchema } from './config.js';
import { assert, object, stringify, ToolError } from './core.js';
import { endpoint, Http } from './http.js';
import { signKeystoreDidChallenge, signKeystoreDidPayload } from './keystore.js';
import { checkLocalRecord, localRecordDirectory } from './keystore-files.js';
import { publicIdentity, validateAddress, verifySignature } from './offline.js';
import { redactSecrets } from './redact.js';
export function createDidWriteKeystoreSigner(input) {
    return {
        address: input.address,
        publicKey: input.publicKey,
        algorithm: input.algorithm,
        reviewLogin: input.reviewLogin,
        confirmSubmit: input.confirmSubmit,
        signLoginChallenge: (challenge) => signKeystoreDidChallenge(input.keystore, input.password, input.publicKey, challenge),
        signWritePayload: (messageHex) => signKeystoreDidPayload(input.keystore, input.password, input.publicKey, messageHex)
    };
}
const id = z.string().trim().min(1);
const bid = id.refine(validateAddress, 'Expected a valid BID.');
const operationUuid = z.string().uuid();
const writeActions = z.discriminatedUnion('action', [
    z.object({
        action: z.literal('holder-apply'),
        operationId: operationUuid.optional(),
        templateId: id,
        rawContent: z.string().min(1).optional(),
        subject: z.record(z.string(), z.unknown()).optional(),
        hold: z.number().int().safe().nonnegative().optional(),
        assertFirst: z.boolean().optional()
    }).strict(),
    z.object({
        action: z.literal('issuer-create-template'),
        operationId: operationUuid.optional(),
        name: id,
        industryId: id,
        categoryId: id,
        version: id,
        data: z.string().min(1),
        userType: z.union([id, z.number().int().safe().nonnegative()]),
        remark: z.string().optional()
    }).strict(),
    z.object({
        action: z.literal('issuer-issue'),
        operationId: operationUuid.optional(),
        applyNo: id,
        status: z.literal(2),
        isSel: z.union([z.literal(0), z.literal(1)]).optional(),
        reason: z.string().optional(),
        auditContent: z.string().optional(),
        expectedHolderBid: bid.optional(),
        expectedTemplateId: id.optional()
    }).strict(),
    z.object({
        action: z.literal('issuer-reject'),
        operationId: operationUuid.optional(),
        applyNo: id,
        reason: z.string().optional()
    }).strict(),
    z.object({
        action: z.literal('issuer-revoke'),
        operationId: operationUuid.optional(),
        credentialBid: id,
        auditNodeAddress: id.optional(),
        remark: z.string().optional()
    }).strict()
]);
export function parseDidWriteAction(value) {
    const parsed = writeActions.safeParse(value);
    assert(parsed.success, 'DID_INPUT', 'Use a supported DID write action and its documented fields.');
    const input = parsed.data;
    if (input.action === 'holder-apply') {
        assert(input.rawContent !== undefined || input.subject !== undefined, 'DID_INPUT', 'holder-apply requires rawContent or subject.');
        assert(!(input.rawContent !== undefined && input.subject !== undefined), 'DID_INPUT', 'Provide either rawContent or subject, not both.');
    }
    return input;
}
export const didWritePaths = {
    assert: 'server/credential/assert',
    apply: 'server/credential/apply',
    templateCreateBlob: 'server/vc/create/template/blob',
    templateCreateSubmit: 'server/vc/create/template/submit',
    issueBlob: 'server/vc/issue/audit/blob',
    issueSubmit: 'server/vc/issue/audit/submit',
    issueDisApprove: 'server/vc/audit/disApprove',
    revocationBlob: 'server/vc/revocation/blob',
    revocationSubmit: 'server/vc/revocation/submit'
};
const portalWriteRoutes = {
    templateCreateBlob: 'api/omp/credential/create/template/blob',
    templateCreateSubmit: 'api/omp/credential/create/template/submit',
    issueBlob: 'api/omp/credential/issue/audit/blob',
    issueSubmit: 'api/omp/credential/issue/audit/submit',
    issueDisApprove: 'api/omp/credential/audit/disApprove',
    revocationBlob: 'api/omp/credential/revocation/blob',
    revocationSubmit: 'api/omp/credential/revocation/submit'
};
const recordSchema = z.object({
    version: z.literal(1),
    operationId: operationUuid,
    action: z.enum(['holder-apply', 'issuer-create-template', 'issuer-issue', 'issuer-reject', 'issuer-revoke']),
    status: z.enum(['pending', 'submitted', 'submitted_unverified', 'indeterminate']),
    bid: bid,
    publicKey: id,
    routeMode: z.enum(['standard', 'issuer-portal']),
    urls: z.array(z.string().url()).min(1),
    business: z.record(z.string(), z.unknown()),
    blobId: id.optional(),
    payloadId: id.optional(),
    txHash: id.optional(),
    signingDigests: z.record(z.string(), z.string().regex(/^[a-f0-9]{64}$/u)).optional(),
    remoteIdentifiers: z.record(z.string(), z.string().min(1)).optional(),
    createdAt: z.string().datetime(),
    updatedAt: z.string().datetime()
}).strict();
function sha256Hex(value) {
    return createHash('sha256').update(value, 'utf8').digest('hex');
}
function signingMessageHex(value) {
    return /^[0-9a-fA-F]+$/u.test(value) && value.length % 2 === 0 ? value : Buffer.from(value, 'utf8').toString('hex');
}
function decodeHexIfHex(value) {
    if (value.includes('.') || !/^[0-9a-fA-F]+$/u.test(value) || value.length % 2 !== 0)
        return value;
    const decoded = Buffer.from(value, 'hex').toString('utf8');
    return decoded.includes('.') ? decoded : value;
}
function canonicalBase64UrlJson(part) {
    assert(/^[A-Za-z0-9_-]+$/u.test(part), 'DID_BLOB', 'JWS signing input must use unpadded base64url.');
    const bytes = Buffer.from(part, 'base64url');
    assert(bytes.toString('base64url') === part, 'DID_BLOB', 'JWS signing input must use canonical base64url.');
    return object(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)));
}
function inspectIssueSigningInput(rawPayload, issuerBid, expectedHolderBid, expectedTemplateId) {
    const decoded = decodeHexIfHex(rawPayload);
    const parts = decoded.split('.');
    assert(parts.length === 2, 'DID_BLOB', 'Issue payload must be a two-part compact JWS signing input.');
    const header = canonicalBase64UrlJson(parts[0]);
    const payload = canonicalBase64UrlJson(parts[1]);
    assert(typeof header.alg === 'string' && header.alg.length > 0 && header.alg.toLowerCase() !== 'none', 'DID_BLOB', 'Issue payload header must declare a signing algorithm.');
    assert(payload.issuer === issuerBid, 'DID_BLOB', 'Issue payload issuer does not match the selected issuer BID.');
    const subject = object(payload.credentialSubject);
    assert(typeof subject.id === 'string' && subject.id.length > 0, 'DID_BLOB', 'Issue payload must identify a credentialSubject.id.');
    assert(expectedHolderBid === undefined || subject.id === expectedHolderBid, 'DID_BLOB', 'Issue payload subject does not match the expected holder BID.');
    assert(expectedTemplateId === undefined || payload.templateId === expectedTemplateId, 'DID_BLOB', 'Issue payload templateId does not match the expected template.');
    return {
        decoded,
        claims: {
            headerAlg: header.alg,
            issuer: payload.issuer,
            subjectId: subject.id,
            ...(typeof payload.id === 'string' ? { credentialId: payload.id } : {}),
            ...(typeof payload.templateId === 'string' ? { templateId: payload.templateId } : {}),
            ...(typeof payload.issuanceDate === 'string' ? { issuanceDate: payload.issuanceDate } : {}),
            ...(typeof payload.validBefore === 'string' ? { validBefore: payload.validBefore } : {})
        }
    };
}
async function saveExclusiveRecord(path, record, checked) {
    let file;
    try {
        file = await open(path, 'wx', 0o600);
    }
    catch (error) {
        if (error.code === 'EEXIST') {
            throw new ToolError('DID_DUPLICATE_OPERATION', 'An operation record already exists for this operationId. Query the platform instead of submitting again.');
        }
        throw new ToolError('JOURNAL', 'Local DID operation record could not be created.');
    }
    try {
        if (checked)
            await checkLocalRecord(path);
        await file.writeFile(stringify(record));
        await file.sync();
    }
    finally {
        await file.close();
    }
}
async function replaceRecord(path, record, checked) {
    const temporary = `${path}.${randomUUID()}.tmp`;
    try {
        await saveExclusiveRecord(temporary, record, checked);
        if (checked)
            await checkLocalRecord(path);
        await rename(temporary, path);
    }
    finally {
        await unlink(temporary).catch(() => undefined);
    }
}
function nextActionFor(action) {
    switch (action) {
        case 'holder-apply': return 'Query holder-application-status with the returned applyNo to track review outcome.';
        case 'issuer-create-template': return 'Query issuer-templates to check template auditStatus before holder applications.';
        case 'issuer-issue': return 'Query issuer-applications / issuer-application-detail and holder-download to confirm issuance.';
        case 'issuer-reject': return 'Query issuer-applications / issuer-application-detail to confirm terminal rejected status (3).';
        case 'issuer-revoke': return 'Run verifier revocation check to confirm the credential is revoked.';
    }
}
export async function readDidWriteRecord(operationId, directory) {
    assert(operationUuid.safeParse(operationId).success, 'OPERATION_ID', 'Expected an operation UUID.');
    const checked = directory === undefined;
    const dir = directory ?? await localRecordDirectory('did');
    const path = join(dir, `${operationId}.json`);
    try {
        if (checked)
            await checkLocalRecord(path);
        const parsed = recordSchema.parse(JSON.parse(await readFile(path, 'utf8')));
        if (checked)
            await checkLocalRecord(path);
        assert(parsed.operationId === operationId, 'JOURNAL', 'Local DID record does not match the requested operationId.');
        return parsed;
    }
    catch (error) {
        if (error instanceof ToolError)
            throw error;
        throw new ToolError('JOURNAL', 'Local DID operation record could not be read or validated. No raw file content or filesystem error was emitted.');
    }
}
export class DidWrites {
    sdk;
    http;
    config;
    constructor(config, sdk, http = new Http()) {
        this.sdk = sdk;
        this.http = http;
        const parsed = configSchema.safeParse(config);
        assert(parsed.success && parsed.data.did, 'CONFIG', 'A confirmed international DID deployment is required.');
        this.config = parsed.data;
    }
    // Internal adapter only: callbacks do not prove a trusted local terminal or human authorization.
    async execute(value, signer, options) {
        const input = parseDidWriteAction(value);
        const operationId = input.operationId ?? randomUUID();
        const did = this.config.did;
        const isIssuer = input.action.startsWith('issuer-');
        const portal = did.routeMode === 'issuer-portal' && isIssuer;
        const identity = publicIdentity(signer.publicKey);
        const algorithm = encryption.getCryptoTypeFromPubKey(signer.publicKey);
        assert(identity.address === signer.address &&
            ((signer.algorithm === 'ED25519' && algorithm === encryption.CRYPTO_ED25519) ||
                (signer.algorithm === 'SM2' && algorithm === encryption.CRYPTO_SM2)), 'DID_IDENTITY', 'Signer public key, algorithm and BID must identify the same supported identity.');
        const address = identity.address;
        const publicKey = identity.publicKey;
        const route = (key) => portal && key in portalWriteRoutes
            ? portalWriteRoutes[key]
            : didWritePaths[key];
        const randomUrl = endpoint(did.platformUrl, 'server/bid/auth/random').href;
        const authUrl = endpoint(did.platformUrl, 'server/bid/auth').href;
        const portalLoginUrl = endpoint(did.credentialUrl, 'api/omp/sp/user/login').href;
        const loginUrls = [randomUrl, authUrl, ...(portal ? [portalLoginUrl] : [])];
        const businessUrls = [];
        if (input.action === 'holder-apply') {
            if (input.assertFirst ?? true)
                businessUrls.push(endpoint(did.platformUrl, route('assert')).href);
            businessUrls.push(endpoint(did.platformUrl, route('apply')).href);
        }
        else if (input.action === 'issuer-create-template') {
            businessUrls.push(endpoint(did.credentialUrl, route('templateCreateBlob')).href);
            businessUrls.push(endpoint(did.credentialUrl, route('templateCreateSubmit')).href);
        }
        else if (input.action === 'issuer-issue') {
            businessUrls.push(endpoint(did.credentialUrl, route('issueBlob')).href);
            businessUrls.push(endpoint(did.credentialUrl, route('issueSubmit')).href);
        }
        else if (input.action === 'issuer-reject') {
            businessUrls.push(endpoint(did.credentialUrl, route('issueDisApprove')).href);
        }
        else if (input.action === 'issuer-revoke') {
            businessUrls.push(endpoint(did.credentialUrl, route('revocationBlob')).href);
            businessUrls.push(endpoint(did.credentialUrl, route('revocationSubmit')).href);
        }
        const calls = [...loginUrls, ...businessUrls];
        const loginEnd = loginUrls.length;
        const submitStep = calls.length - 1;
        const checkedDirectory = options?.recordDirectory === undefined;
        const recordDir = options?.recordDirectory ?? await localRecordDirectory('did');
        const recordFile = join(recordDir, `${operationId}.json`);
        const businessSummary = (() => {
            switch (input.action) {
                case 'holder-apply':
                    return { templateId: input.templateId, ...(input.hold === undefined ? {} : { hold: input.hold }), assertFirst: input.assertFirst ?? true };
                case 'issuer-create-template':
                    return { name: input.name, industryId: input.industryId, categoryId: input.categoryId, version: input.version, userType: input.userType, dataDigest: sha256Hex(input.data) };
                case 'issuer-issue':
                    return { applyNo: input.applyNo, status: input.status, ...(input.isSel === undefined ? {} : { isSel: input.isSel }), ...(input.expectedHolderBid ? { expectedHolderBid: input.expectedHolderBid } : {}), ...(input.expectedTemplateId ? { expectedTemplateId: input.expectedTemplateId } : {}) };
                case 'issuer-reject':
                    return { applyNo: input.applyNo, status: 3, ...(input.reason === undefined ? {} : { reason: input.reason }) };
                case 'issuer-revoke':
                    return { credentialBid: input.credentialBid, ...(input.auditNodeAddress === undefined ? {} : { auditNodeAddress: input.auditNodeAddress }) };
            }
        })();
        let active = true;
        let call = 0;
        let challenge;
        let loginSignature;
        let walletToken;
        let authenticatedToken;
        let blobId;
        let payloadId;
        let txHash;
        let expectedSignInputs = [];
        let signingDigests;
        let jwsClaims;
        let writeSignatures = [];
        let recordWritten = false;
        let currentRecord;
        let submitted = false;
        let confirmed = false;
        let submitHttpStatus;
        let submitPlatformErrorCode;
        const persistPendingRecord = async () => {
            const now = new Date().toISOString();
            const record = {
                version: 1,
                operationId,
                action: input.action,
                status: 'pending',
                bid: address,
                publicKey,
                routeMode: did.routeMode,
                urls: [...calls],
                business: businessSummary,
                ...(blobId ? { blobId } : {}),
                ...(payloadId ? { payloadId } : {}),
                ...(txHash ? { txHash } : {}),
                ...(signingDigests ? { signingDigests } : {}),
                createdAt: now,
                updatedAt: now
            };
            await saveExclusiveRecord(recordFile, record, checkedDirectory);
            currentRecord = record;
            recordWritten = true;
        };
        const confirmAndRecord = async () => {
            assert(!confirmed, 'DID_WRITE', 'Write confirmation was invoked more than once.');
            const approved = await signer.confirmSubmit({
                operationId,
                action: input.action,
                bid: address,
                publicKey,
                urls: [...calls],
                business: structuredClone(businessSummary),
                ...(signingDigests ? {
                    signing: {
                        ...(blobId ? { blobId } : {}),
                        ...(payloadId ? { payloadId } : {}),
                        ...(txHash ? { txHash } : {}),
                        digests: { ...signingDigests },
                        ...(jwsClaims ? { jwsClaims: { ...jwsClaims } } : {})
                    }
                } : {})
            });
            if (approved !== true)
                throw new ToolError('DID_DECLINED', 'Write submission was not approved. No local record was created and no submit request was sent.', 'cancelled');
            confirmed = true;
            await persistPendingRecord();
        };
        const guardedLoginSigner = {
            address,
            publicKey,
            algorithm: signer.algorithm,
            async sign(messageHex) {
                assert(active && call === 1 && challenge !== undefined && loginSignature === undefined && messageHex === challenge, 'DID_CHALLENGE', 'Login signing only accepts the current challenge once.');
                const value = await signer.signLoginChallenge(messageHex);
                assert(typeof value === 'string' && value.length > 0 && verifySignature(messageHex, value, publicKey), 'DID_SIGNATURE', 'Login signer did not return a valid signature for the current challenge.');
                loginSignature = value;
                return value;
            }
        };
        const guardedPayloadSigner = {
            address,
            publicKey,
            algorithm: signer.algorithm,
            async sign(messageHex) {
                const index = writeSignatures.length;
                assert(active && call === submitStep && expectedSignInputs.length > 0 && index < expectedSignInputs.length, 'DID_WRITE_SIGN', 'Unexpected DID write signing call.');
                assert(messageHex === expectedSignInputs[index], 'DID_WRITE_SIGN', 'Signing input does not match the verified server blob or payload.');
                if (index === 0)
                    await confirmAndRecord();
                const value = await signer.signWritePayload(messageHex);
                assert(typeof value === 'string' && value.length > 0 && verifySignature(messageHex, value, publicKey), 'DID_SIGNATURE', 'Write signer did not return a valid signature for the verified payload.');
                writeSignatures.push(value);
                return value;
            }
        };
        const expectedBusinessBody = (step) => {
            if (input.action === 'holder-apply') {
                const isAssert = (input.assertFirst ?? true) && step === loginEnd;
                if (isAssert)
                    return { templateId: input.templateId, bid: address, ...(input.hold === undefined ? {} : { hold: input.hold }) };
                return {
                    content: input.rawContent ?? JSON.stringify(input.subject ?? {}),
                    templateId: input.templateId,
                    bid: address,
                    publicKey,
                    ...(input.hold === undefined ? {} : { hold: input.hold })
                };
            }
            if (input.action === 'issuer-create-template') {
                if (step === loginEnd) {
                    return {
                        name: input.name, industryId: input.industryId, categoryId: input.categoryId,
                        version: input.version, data: input.data, userType: input.userType, issuerBid: address,
                        ...(input.remark === undefined ? {} : { remark: input.remark })
                    };
                }
                assert(blobId !== undefined && writeSignatures.length === 1, 'DID_WRITE', 'Template submit requires verified blobId and signature.');
                return { blobId, signBlob: writeSignatures[0], publicKey };
            }
            if (input.action === 'issuer-issue') {
                if (step === loginEnd) {
                    return {
                        applyNo: input.applyNo, status: input.status, auditBid: address, alg: signer.algorithm,
                        ...(input.isSel === undefined ? {} : { isSel: input.isSel }),
                        ...(input.reason === undefined ? {} : { reason: input.reason }),
                        ...(input.auditContent === undefined ? {} : { auditContent: input.auditContent })
                    };
                }
                assert(payloadId !== undefined && writeSignatures.length === 2, 'DID_WRITE', 'Issue submit requires verified payloadId and both signatures.');
                return { auditBid: address, payloadId, signPayload: writeSignatures[0], signBcTxBlob: writeSignatures[1], publicKey };
            }
            if (input.action === 'issuer-reject') {
                return { applyNo: input.applyNo, status: 3, auditBid: address, alg: signer.algorithm, ...(input.reason === undefined ? {} : { reason: input.reason }) };
            }
            if (step === loginEnd) {
                return {
                    auditBid: address, credentialBid: input.credentialBid,
                    ...(input.auditNodeAddress === undefined ? {} : { auditNodeAddress: input.auditNodeAddress }),
                    ...(input.remark === undefined ? {} : { remark: input.remark })
                };
            }
            assert(blobId !== undefined && writeSignatures.length === 1, 'DID_WRITE', 'Revocation submit requires verified blobId and signature.');
            return { blobId, signBlob: writeSignatures[0], publicKey };
        };
        const fetcher = async (url, init) => {
            assert(active && call < calls.length, 'DID_REQUEST', 'Unexpected DID write request.');
            const step = call++;
            const actual = new URL(String(url));
            assert(actual.href === calls[step] && (init?.method ?? 'GET').toUpperCase() === 'POST', 'DID_REQUEST', 'DID write request did not match the expected endpoint or method.');
            const body = typeof init?.body === 'string' ? JSON.parse(init.body) : undefined;
            const headers = new Headers(init?.headers);
            if (step === 0) {
                assert(!headers.has('accessToken') && isDeepStrictEqual(body, { bid: address }), 'DID_REQUEST', 'Challenge request did not match the selected BID.');
            }
            else if (step === 1) {
                assert(!headers.has('accessToken') && challenge !== undefined && loginSignature !== undefined && isDeepStrictEqual(body, { randomStr: challenge, signBlob: loginSignature, publicKey }), 'DID_REQUEST', 'Authentication request did not match the signed challenge.');
            }
            else if (portal && step === 2) {
                assert(!headers.has('accessToken') && walletToken !== undefined && isDeepStrictEqual(body, { accessToken: walletToken }), 'DID_REQUEST', 'Issuer portal login did not match the wallet token.');
            }
            else {
                assert(authenticatedToken !== undefined && headers.get('accessToken') === authenticatedToken, 'DID_REQUEST', 'Authenticated DID request did not match the active session.');
                assert(isDeepStrictEqual(body, expectedBusinessBody(step)), 'DID_REQUEST', 'DID write request body did not match the reviewed parameters.');
                if (step === submitStep) {
                    if (!confirmed)
                        await confirmAndRecord();
                    assert(recordWritten && confirmed, 'DID_WRITE', 'Exclusive local record and confirmation are required before submission.');
                    submitted = true;
                }
            }
            const response = await this.http.request(actual, 'POST', body, headers.has('accessToken') ? { accessToken: headers.get('accessToken') } : {}, step === submitStep);
            if (step === submitStep) {
                submitHttpStatus = response.status;
                try {
                    const peek = await response.clone().json();
                    if (peek !== null && typeof peek === 'object' && !Array.isArray(peek)) {
                        const code = peek.errorCode;
                        if (typeof code === 'number' && Number.isInteger(code) && code !== 0) {
                            submitPlatformErrorCode = code;
                        }
                    }
                }
                catch {
                    // Keep non-JSON submit responses handled by downstream parser.
                }
            }
            if (step === 0) {
                const result = object(await response.clone().json());
                const data = object(result.data);
                assert(result.errorCode === 0 && typeof data.randomStr === 'string' && /^(?:[a-fA-F0-9]{2})+$/.test(data.randomStr), 'DID_CHALLENGE', 'Expected a successful challenge response containing complete hexadecimal bytes.');
                challenge = data.randomStr;
            }
            else if (step === 1 || (portal && step === 2)) {
                const result = object(await response.clone().json());
                const data = object(result.data);
                assert(result.errorCode === 0 && typeof data.accessToken === 'string' && data.accessToken.length > 0, 'DID_SESSION', 'Authentication did not return a valid session token.');
                if (portal && step === 1)
                    walletToken = data.accessToken;
                else
                    authenticatedToken = data.accessToken;
            }
            else if (step === loginEnd && step < submitStep) {
                if (input.action === 'issuer-create-template' || input.action === 'issuer-revoke') {
                    const envelope = object(await response.clone().json());
                    assert(envelope.errorCode === 0, 'DID_BLOB', 'Platform rejected the blob preparation request.');
                    const data = object(envelope.data);
                    assert(typeof data.blobId === 'string' && data.blobId.length > 0 && typeof data.blob === 'string' && data.blob.length > 0, 'DID_BLOB', 'Blob preparation did not return blobId and blob.');
                    blobId = data.blobId;
                    txHash = typeof data.txHash === 'string' && data.txHash.length > 0 ? data.txHash : undefined;
                    const signHex = signingMessageHex(data.blob);
                    expectedSignInputs = [signHex];
                    signingDigests = { blobSha256: sha256Hex(signHex) };
                }
                else if (input.action === 'issuer-issue') {
                    const envelope = object(await response.clone().json());
                    assert(envelope.errorCode === 0, 'DID_BLOB', 'Platform rejected the issue blob preparation request.');
                    const data = object(envelope.data);
                    assert(typeof data.payloadId === 'string' && data.payloadId.length > 0 && typeof data.payload === 'string' && data.payload.length > 0 && typeof data.bcTxBlob === 'string' && data.bcTxBlob.length > 0, 'DID_BLOB', 'Issue preparation did not return payloadId, payload and bcTxBlob.');
                    const inspected = inspectIssueSigningInput(data.payload, address, input.expectedHolderBid, input.expectedTemplateId);
                    payloadId = data.payloadId;
                    const payloadHex = signingMessageHex(inspected.decoded);
                    const txHex = signingMessageHex(data.bcTxBlob);
                    expectedSignInputs = [payloadHex, txHex];
                    signingDigests = { payloadSha256: sha256Hex(payloadHex), bcTxBlobSha256: sha256Hex(txHex) };
                    jwsClaims = inspected.claims;
                }
            }
            return response;
        };
        let token;
        try {
            if (await signer.reviewLogin({ bid: address, publicKey, request: { action: input.action, operationId, ...businessSummary }, urls: [...calls] }) !== true) {
                return { status: 'cancelled', operationId, error: { code: 'DID_DECLINED', message: 'Login was not approved. No request was sent.' } };
            }
            this.sdk.configureBidSdk({
                vcPlatformUrl: did.platformUrl,
                vcCredentialUrl: did.credentialUrl,
                ...(did.revocationUrl ? { vcRevocationUrl: did.revocationUrl } : {})
            });
            const vc = this.sdk.createVcOperations();
            const platform = vc.platform.create({
                fetcher,
                timeoutMs: 15000,
                shouldRetryOn: () => false,
                ...(portal ? { routes: portalWriteRoutes } : {})
            });
            const login = { bid: address, signer: guardedLoginSigner };
            const session = portal ? await platform.loginAsIssuerPortal(login) : await platform.login(login);
            assert(call === loginEnd && session.bid === address && session.publicKey === publicKey && authenticatedToken !== undefined && session.accessToken === authenticatedToken, 'DID_SESSION', 'Login returned an inconsistent identity or token.');
            token = session.accessToken;
            let result;
            let returnsVoid = false;
            const remoteIdentifiers = {};
            switch (input.action) {
                case 'holder-apply': {
                    const holder = vc.holder.create(platform);
                    if (input.assertFirst ?? true) {
                        await holder.assertApplication(session, { templateId: input.templateId, ...(input.hold === undefined ? {} : { hold: input.hold }) });
                    }
                    const applyNo = await holder.applyCredential(session, {
                        templateId: input.templateId,
                        ...(input.rawContent !== undefined ? { rawContent: input.rawContent } : { subject: input.subject }),
                        ...(input.hold === undefined ? {} : { hold: input.hold })
                    });
                    assert(typeof applyNo === 'string' && applyNo.length > 0, 'DID_RESPONSE', 'Application submission did not return applyNo.');
                    remoteIdentifiers.applyNo = applyNo;
                    result = { applyNo };
                    break;
                }
                case 'issuer-create-template': {
                    const created = await vc.issuer.create(platform).createTemplate(session, {
                        issuer: { bid: address, signer: guardedPayloadSigner },
                        name: input.name,
                        industryId: input.industryId,
                        categoryId: input.categoryId,
                        version: input.version,
                        data: input.data,
                        userType: input.userType,
                        ...(input.remark === undefined ? {} : { remark: input.remark })
                    });
                    assert(typeof created.templateBid === 'string' && created.templateBid.length > 0, 'DID_RESPONSE', 'Template creation did not return templateBid.');
                    remoteIdentifiers.templateBid = created.templateBid;
                    result = { templateBid: created.templateBid, blobId };
                    break;
                }
                case 'issuer-issue': {
                    const issued = await vc.issuer.create(platform).issue(session, {
                        issuer: { bid: address, signer: guardedPayloadSigner },
                        applyNo: input.applyNo,
                        status: input.status,
                        ...(input.isSel === undefined ? {} : { isSel: input.isSel }),
                        ...(input.reason === undefined ? {} : { reason: input.reason }),
                        ...(input.auditContent === undefined ? {} : { auditContent: input.auditContent })
                    });
                    assert(issued.payloadId === payloadId, 'DID_RESPONSE', 'Issue response payloadId did not match the signed payload.');
                    remoteIdentifiers.payloadId = issued.payloadId;
                    if (typeof issued.credentialId === 'string' && issued.credentialId.length > 0)
                        remoteIdentifiers.credentialId = issued.credentialId;
                    result = {
                        payloadId: issued.payloadId,
                        ...(issued.credentialId ? { credentialId: issued.credentialId } : {}),
                        submitResult: issued.submitResult
                    };
                    break;
                }
                case 'issuer-reject': {
                    await vc.issuer.create(platform).reject(session, {
                        issuer: { bid: address, signer: guardedPayloadSigner },
                        applyNo: input.applyNo,
                        ...(input.reason === undefined ? {} : { reason: input.reason })
                    });
                    returnsVoid = true;
                    break;
                }
                case 'issuer-revoke': {
                    await vc.issuer.create(platform).revoke(session, {
                        issuer: { bid: address, signer: guardedPayloadSigner },
                        credentialBid: input.credentialBid,
                        ...(input.auditNodeAddress === undefined ? {} : { auditNodeAddress: input.auditNodeAddress }),
                        ...(input.remark === undefined ? {} : { remark: input.remark })
                    });
                    returnsVoid = true;
                    break;
                }
            }
            assert(Number(call) === calls.length, 'DID_RESPONSE', 'Write did not complete the expected request sequence.');
            const secrets = [token, walletToken].filter((item) => item !== undefined);
            const nextStatus = returnsVoid ? 'submitted_unverified' : 'submitted';
            if (currentRecord) {
                const updated = {
                    ...currentRecord,
                    status: nextStatus,
                    ...(Object.keys(remoteIdentifiers).length > 0 ? { remoteIdentifiers } : {}),
                    updatedAt: new Date().toISOString()
                };
                await replaceRecord(recordFile, updated, checkedDirectory);
            }
            if (returnsVoid) {
                return {
                    status: 'indeterminate',
                    operationId,
                    nextAction: nextActionFor(input.action),
                    data: redactSecrets({
                        action: input.action,
                        bid: address,
                        recordFile,
                        submitted: true,
                        verified: false,
                        reconciliationRequired: true,
                        ...(blobId ? { blobId } : {})
                    }, secrets),
                    warnings: ['Platform returned void; this does not prove final state. Query the platform to verify the resulting status.']
                };
            }
            return {
                status: 'pending',
                operationId,
                nextAction: nextActionFor(input.action),
                data: redactSecrets({
                    action: input.action,
                    bid: address,
                    recordFile,
                    verified: false,
                    reconciliationRequired: true,
                    result
                }, secrets),
                warnings: ['Platform acceptance does not prove final audit approval, on-chain confirmation or credential validity. Query the platform to verify final state.']
            };
        }
        catch (error) {
            if (submitted) {
                if (currentRecord) {
                    await replaceRecord(recordFile, {
                        ...currentRecord,
                        status: 'indeterminate',
                        updatedAt: new Date().toISOString()
                    }, checkedDirectory).catch(() => undefined);
                }
                const httpMatch = error instanceof ToolError && error.code === 'HTTP'
                    ? /^Remote service returned HTTP (\d+)\.$/.exec(error.message)
                    : null;
                const httpStatus = submitHttpStatus ?? (httpMatch ? Number(httpMatch[1]) : undefined);
                const failureCategory = submitPlatformErrorCode !== undefined
                    ? 'platform_error'
                    : httpMatch !== null
                        ? 'http_error'
                        : (error instanceof z.ZodError || (error instanceof ToolError && (error.code === 'DID_RESPONSE' || error.code === 'SHAPE')))
                            ? 'response_schema'
                            : 'network_or_unknown';
                return {
                    status: 'indeterminate',
                    operationId,
                    nextAction: nextActionFor(input.action),
                    data: {
                        action: input.action,
                        bid: address,
                        recordFile,
                        submitted: true,
                        verified: false,
                        reconciliationRequired: true,
                        failureCategory,
                        ...(httpStatus !== undefined ? { httpStatus } : {}),
                        ...(submitPlatformErrorCode !== undefined ? { platformErrorCode: submitPlatformErrorCode } : {}),
                        ...(blobId ? { blobId } : {}),
                        ...(payloadId ? { payloadId } : {})
                    },
                    error: {
                        code: 'DID_WRITE_INDETERMINATE',
                        message: 'DID write outcome could not be confirmed. Local record preserved; query the platform before taking any further action. No retry was attempted.'
                    }
                };
            }
            if (error instanceof ToolError && (error.code === 'DID_DECLINED' || error.code === 'DID_DUPLICATE_OPERATION' || error.code === 'DID_BLOB')) {
                return { status: error.status, operationId, error: { code: error.code, message: error.message } };
            }
            return {
                status: 'failed',
                operationId,
                error: {
                    code: 'DID_WRITE',
                    message: 'DID write preparation or login failed before submission. No remote error details or credentials were emitted, and no retry was attempted.'
                }
            };
        }
        finally {
            active = false;
            token = undefined;
            walletToken = undefined;
            authenticatedToken = undefined;
            challenge = undefined;
            loginSignature = undefined;
            expectedSignInputs = [];
            writeSignatures = [];
        }
    }
}
