import { createReadStream } from 'node:fs';
import { stat } from 'node:fs/promises';
import { isDeepStrictEqual } from 'node:util';
import { parseTree } from 'jsonc-parser';
import { z } from 'zod';
import encryption from '@caict-bif/bif-encryption';
import { assert, object, text, ToolError } from './core.js';
import { publicIdentity, verifySignature } from './offline.js';
const limit = 1048576;
const nonempty = z.string().min(1);
const list = z.array(nonempty).min(1);
const payloadSchema = z.object({
    '@context': list, id: nonempty, type: list, issuer: nonempty, issuanceDate: nonempty,
    credentialSubject: z.object({ id: nonempty }).passthrough(),
    templateId: nonempty.optional(), validBefore: nonempty.optional(), revocationId: z.string().optional(), parseType: nonempty.optional()
}).passthrough();
const envelopeSchema = z.object({
    '@context': list, type: list, issuer: z.object({ id: nonempty }).passthrough(),
    issuanceDate: nonempty, credentialSubject: z.record(z.string(), z.unknown()),
    proof: z.object({ jwt: nonempty }).passthrough(), validBefore: nonempty.optional()
}).passthrough();
class ExactNumber {
    value;
    constructor(source) {
        const [, sign, integer, fraction = '', exponent = '0'] = /^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/u.exec(source);
        const digits = (integer + fraction).replace(/^0+/u, '');
        const coefficient = digits.replace(/0+$/u, '');
        this.value = coefficient ? `${sign}${coefficient}e${BigInt(exponent) - BigInt(fraction.length) + BigInt(digits.length - coefficient.length)}` : '0';
    }
}
function parse(value) {
    const errors = [];
    const root = parseTree(value, errors, { disallowComments: true, allowTrailingComma: false, allowEmptyContent: false });
    assert(root && errors.length === 0, 'VC_FORMAT', 'Expected strict JSON.');
    // Keep every property and original numeric token; parsed JavaScript numbers can lose precision.
    function read(node) {
        if (node.type === 'number')
            return new ExactNumber(value.slice(node.offset, node.offset + node.length));
        if (node.type === 'array')
            return (node.children ?? []).map(read);
        if (node.type === 'object') {
            const result = Object.create(null);
            for (const property of node.children ?? []) {
                const key = property.children[0].value;
                assert(key !== '__proto__' && key !== 'constructor' && !Object.hasOwn(result, key), 'VC_FORMAT', 'Duplicate or unsafe JSON property.');
                result[key] = read(property.children[1]);
            }
            return result;
        }
        return node.value;
    }
    return object(read(root));
}
function part(value) {
    assert(/^[A-Za-z0-9_-]+$/u.test(value), 'VC_FORMAT', 'JWS parts must be nonempty unpadded base64url.');
    const bytes = Buffer.from(value, 'base64url');
    assert(bytes.toString('base64url') === value, 'VC_FORMAT', 'JWS parts must use canonical base64url.');
    return bytes;
}
function parseCredential(content) {
    assert(Buffer.byteLength(content) <= limit, 'VC_FORMAT', 'Credential input exceeds 1 MiB.');
    let envelope;
    let jws = content.trim();
    if (jws.startsWith('{')) {
        const value = parse(jws);
        assert(!('credentialRequest' in value) && !('verifiableCredential' in value), 'VC_FORMAT', 'Wallet VP is not supported by this credential inspection.');
        assert(envelopeSchema.safeParse(value).success, 'VC_FORMAT', 'Expected the documented proof.jwt credential envelope.');
        envelope = value;
        jws = text(object(envelope.proof).jwt, 'proof.jwt');
    }
    const segments = jws.split('.');
    assert(segments.length === 3, 'VC_FORMAT', 'Expected a three-part compact JWS, not a VP or detached payload.');
    const header = parse(new TextDecoder('utf-8', { fatal: true }).decode(part(segments[0])));
    const payload = parse(new TextDecoder('utf-8', { fatal: true }).decode(part(segments[1])));
    part(segments[2]);
    assert(typeof header.alg === 'string' && header.alg.length > 0 && header.alg.toLowerCase() !== 'none', 'VC_FORMAT', 'Expected a declared signing algorithm, not an unsigned credential.');
    assert(payloadSchema.safeParse(payload).success, 'VC_FORMAT', 'Credential payload does not match the documented Astron VC structure.');
    return { envelope, segments, header, payload };
}
function normalizeDownloadTimestamps(record) {
    const normalized = Object.assign(Object.create(null), record);
    for (const field of ['issuanceDate', 'validBefore']) {
        const value = normalized[field];
        if (typeof value === 'string' && /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/u.test(value)) {
            normalized[field] = `${value.replace(' ', 'T')}Z`;
        }
    }
    return normalized;
}
export function checkDownloadedCredential(value, id, holder) {
    const download = z.object({ jws: nonempty, vc: z.string().nullish(), issueBid: nonempty, issueName: nonempty }).parse(value);
    const { envelope, payload } = parseCredential(download.jws);
    assert(!envelope && payload.id === id && payload.issuer === download.issueBid && object(payload.credentialSubject).id === holder, 'VC_DOWNLOAD', 'Expected a compact credential for the requested ID, issuer and holder.');
    if (download.vc?.trim()) {
        assert(Buffer.byteLength(download.vc) <= limit && isDeepStrictEqual(normalizeDownloadTimestamps(parse(download.vc)), payload), 'VC_DOWNLOAD', 'Credential content differs from the JWS payload.');
    }
}
export function inspectCredential(content) {
    try {
        const { envelope, header, payload } = parseCredential(content);
        const comparedFields = [];
        const mismatches = [];
        let uncheckedFieldCount = 0;
        if (envelope) {
            for (const field of ['@context', 'id', 'type', 'issuanceDate', 'credentialSubject', 'validBefore', 'templateId', 'revocationId', 'parseType']) {
                if (!Object.hasOwn(envelope, field))
                    continue;
                comparedFields.push(field);
                if (!isDeepStrictEqual(envelope[field], payload[field]))
                    mismatches.push(field);
            }
            comparedFields.push('issuer.id');
            if (object(envelope.issuer).id !== payload.issuer)
                mismatches.push('issuer.id');
            uncheckedFieldCount = Object.keys(envelope).filter((key) => !comparedFields.includes(key) && key !== 'issuer' && key !== 'proof').length
                + Object.keys(object(envelope.issuer)).filter((key) => key !== 'id').length
                + Object.keys(object(envelope.proof)).filter((key) => key !== 'jwt').length;
        }
        const data = {
            format: envelope ? 'proof.jwt' : 'compact-jws',
            verification: 'not_performed',
            summary: { headerFieldCount: Object.keys(header).length, payloadFieldCount: Object.keys(payload).length, subjectFieldCount: Object.keys(object(payload.credentialSubject)).length },
            envelopeConsistency: { status: envelope ? (mismatches.length ? 'mismatch' : 'consistent') : 'not_present', comparedFields, mismatches, uncheckedFieldCount }
        };
        const warnings = ['Inspection only: no signature, algorithm compatibility, disclosure, issuer trust, validity, holder possession or revocation checks were performed. Field values and credential content are not returned.'];
        return mismatches.length
            ? { status: 'failed', data, warnings, error: { code: 'VC_ENVELOPE_MISMATCH', message: 'Displayed envelope fields differ from the unverified JWS payload. No cryptographic validity conclusion was made.' } }
            : { status: 'ok', data, warnings };
    }
    catch {
        return { status: 'failed', error: { code: 'VC_FORMAT', message: 'Expected an unambiguous UTF-8 Astron compact JWS or proof.jwt envelope, at most 1 MiB. Wallet VP and malformed or unsigned structures are not supported; no credential content was emitted.' } };
    }
}
export function checkCredentialSignature(content, publicKey) {
    const inspection = inspectCredential(content);
    if (inspection.status !== 'ok')
        return inspection;
    const incomplete = {
        ...object(inspection.data), verification: 'incomplete', conclusion: 'indeterminate',
        checks: { signatureAgainstProvidedKey: 'not_performed', issuerKeyBinding: 'not_performed', issuerTrust: 'not_performed', validity: 'not_performed', revocation: 'not_performed', holderPossession: 'not_performed', disclosure: 'not_performed' }
    };
    const warnings = ['Only the original compact JWS bytes are checked against a caller-provided public key. The key is not established as an authorized issuer key. No trust, validity, revocation, holder or disclosure conclusion was made; credential validity remains indeterminate.'];
    try {
        const { header, payload, segments } = parseCredential(content);
        assert((header.alg === 'ED25519' || header.alg === 'SM2') && Object.keys(header).every((key) => ['alg', 'typ', 'kid'].includes(key)) && ['typ', 'kid'].every((key) => header[key] === undefined || (typeof header[key] === 'string' && header[key].length > 0)), 'VC_SIGNATURE_UNSUPPORTED', 'Only explicit ED25519 or SM2 with optional string typ/kid headers is supported. Header extensions and embedded or remote keys are not used.');
        assert(Array.isArray(payload.type) && payload.type.includes('VerifiableCredential'), 'VC_SIGNATURE_UNSUPPORTED', 'The payload must declare VerifiableCredential. Other signed object types are not supported.');
        const subject = object(payload.credentialSubject);
        assert(payload.parseType === undefined && !Object.values(subject).some((value) => value && typeof value === 'object' && !Array.isArray(value) && Object.hasOwn(value, 'hash')), 'VC_SIGNATURE_UNSUPPORTED', 'Selective disclosure and other parseType profiles require separate verification and are not supported by this raw JWS check.');
        publicIdentity(publicKey);
        const crypto = encryption.getCryptoTypeFromPubKey(publicKey);
        assert((header.alg === 'ED25519' && crypto === encryption.CRYPTO_ED25519) || (header.alg === 'SM2' && crypto === encryption.CRYPTO_SM2), 'VC_SIGNATURE_ALGORITHM', 'The declared algorithm does not match the supplied public key. No compatibility fallback was attempted.');
        // Verify the original signed bytes, never a parsed and reserialized payload.
        const message = Buffer.from(`${segments[0]}.${segments[1]}`, 'utf8').toString('hex');
        let matches = false;
        try {
            matches = verifySignature(message, part(segments[2]).toString('hex'), publicKey);
        }
        catch { /* Malformed signatures are a failed check, not a dependency error to disclose. */ }
        return {
            status: matches ? 'ok' : 'failed',
            data: { ...incomplete, checks: { ...incomplete.checks, signatureAgainstProvidedKey: matches ? 'passed' : 'failed' } }, warnings,
            ...(matches ? {} : { error: { code: 'VC_SIGNATURE_MISMATCH', message: 'The signature did not match the supplied key and original bytes. This alone does not establish credential invalidity or issuer identity.' } })
        };
    }
    catch (error) {
        const supported = error instanceof ToolError && ['VC_SIGNATURE_UNSUPPORTED', 'VC_SIGNATURE_ALGORITHM'].includes(error.code);
        return { status: 'failed', data: incomplete, warnings, error: { code: supported ? error.code : 'VC_SIGNATURE_KEY', message: supported ? error.message : 'A supported Astron encoded public key is required. No key, credential content or raw dependency error was emitted.' } };
    }
}
async function credentialFile(path, check) {
    assert((await stat(path)).isFile(), 'FILE', 'Expected a regular credential file.');
    const chunks = [];
    let bytes = 0;
    for await (const chunk of createReadStream(path)) {
        bytes += chunk.length;
        assert(bytes <= limit, 'VC_FORMAT', 'Credential file exceeds 1 MiB.');
        chunks.push(Buffer.from(chunk));
    }
    let content;
    try {
        content = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
    }
    catch {
        return { status: 'failed', error: { code: 'VC_FORMAT', message: 'Credential file must contain valid UTF-8. No content was emitted.' } };
    }
    return check(content);
}
export async function inspectCredentialFile(path) {
    return credentialFile(path, inspectCredential);
}
export async function checkCredentialSignatureFile(path, publicKey) {
    try {
        return await credentialFile(path, (content) => checkCredentialSignature(content, publicKey));
    }
    catch {
        return { status: 'failed', error: { code: 'VC_FORMAT', message: 'Expected a readable regular UTF-8 credential file, at most 1 MiB. No file content, path or raw filesystem error was emitted.' } };
    }
}
