import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { parseTree, type Node, type ParseError } from 'jsonc-parser';
import { z } from 'zod';
import encryption from '@caict-bif/bif-encryption';
import { assert, object, text, ToolError, type Result } from './core.js';
import { Http, type Transport } from './http.js';
import { publicIdentity, validateAddress, verifySignature } from './offline.js';
import type { Bop } from './bop.js';

export const BID_CONTRACT_ADDRESSES = {
  DDO: 'did:bid:efosSF8ce2ifUDvuQj8hkZoG9iRuKuDM',
  TDS: 'did:bid:ef3bXwGBcqmJyw314ZWh5jadKq7X48nf',
  IAM: 'did:bid:efrc9NbRXt3LWSVBDQqgAGK21McegNM2'
} as const;

export type VerificationCheckState = 'passed' | 'failed' | 'skipped';

export type IssuerDidDocument = {
  id: string;
  publicKey?: Array<{
    id: string;
    type: string;
    controller: string;
    publicKeyHex: string;
  }>;
  authentication?: string[];
};

export type IssuerDocumentReader = {
  get(issuerBid: string): Promise<IssuerDidDocument | undefined>;
};

export type MetadataEntry = {
  key: string;
  value: string;
};

export type ChainMetadataReader = {
  get(address: string, key: string): Promise<MetadataEntry[]>;
};

export type VerifyDidCredentialInput = {
  credential: string;
  revocationUrl?: string;
  transport?: Transport;
  issuerDocumentReader?: IssuerDocumentReader;
  issuerPublicKeys?: string[];
  metadataReader?: ChainMetadataReader;
  contracts?: { iam?: string; tds?: string };
  now?: Date;
};

export type HolderPresentationInput = {
  presentation: string;
  expectedChallenge: string;
  expectedDomain: string;
  holderPublicKey: string;
  expectedCredentialIds?: string[];
  consumeNonce?: (nonce: string) => boolean | Promise<boolean>;
  now?: Date;
  maxClockSkewMs?: number;
};

export type SelectiveDisclosureInput = {
  credential: string;
  issuerPublicKey: string;
  sm3Hash?: (input: string) => string;
};

const MAX_INPUT_BYTES = 1048576;
const nonempty = z.string().min(1);
const nonemptyList = z.array(nonempty).min(1);
const bidString = nonempty.refine(validateAddress, 'Expected a valid BID.');

const vcPayloadSchema = z.object({
  '@context': nonemptyList,
  id: nonempty,
  type: nonemptyList,
  issuer: bidString,
  issuanceDate: nonempty,
  credentialSubject: z.object({ id: nonempty }).passthrough(),
  templateId: nonempty.optional(),
  validBefore: nonempty.optional(),
  revocationId: z.string().optional(),
  parseType: nonempty.optional()
}).passthrough();

const vcEnvelopeSchema = z.object({
  '@context': nonemptyList,
  type: nonemptyList,
  issuer: z.object({ id: nonempty }).passthrough(),
  issuanceDate: nonempty,
  credentialSubject: z.record(z.string(), z.unknown()),
  proof: z.object({ jwt: nonempty }).passthrough(),
  validBefore: nonempty.optional()
}).passthrough();

const ddoSchema = z.object({
  id: nonempty,
  publicKey: z.array(z.object({
    id: nonempty,
    type: z.string(),
    controller: z.string(),
    publicKeyHex: z.string()
  })).optional(),
  authentication: z.array(nonempty).optional()
});

const revocationEnvelopeSchema = z.object({
  errorCode: z.union([z.literal(0), z.literal(0n)]),
  data: z.object({
    revoked: z.boolean(),
    id: z.string().optional(),
    issuer: z.string().optional(),
    issuerBid: z.string().optional()
  })
});

const adminListSchema = z.array(bidString);
const metadataEntrySchema = z.object({ key: z.string(), value: z.string() }).passthrough();

const holderPresentationPayloadSchema = z.object({
  type: z.literal('AstronHolderPresentation'),
  holder: bidString,
  challenge: nonempty,
  nonce: nonempty,
  domain: nonempty,
  issuedAt: nonempty,
  expiresAt: nonempty,
  credentialIds: z.array(nonempty).min(1)
}).strict();

const disclosureFieldSchema = z.object({
  hash: nonempty,
  value: z.string().optional(),
  salt: z.string().optional()
}).strict();

function parseStrictJson(value: string): Record<string, unknown> {
  const errors: ParseError[] = [];
  const root = parseTree(value, errors, { disallowComments: true, allowTrailingComma: false, allowEmptyContent: false });
  assert(root && errors.length === 0, 'VC_FORMAT', 'Expected strict JSON.');
  function read(node: Node): unknown {
    if (node.type === 'array') return (node.children ?? []).map(read);
    if (node.type === 'object') {
      const result: Record<string, unknown> = Object.create(null);
      for (const property of node.children ?? []) {
        const key: string = property.children![0]!.value;
        assert(key !== '__proto__' && key !== 'constructor' && !Object.hasOwn(result, key), 'VC_FORMAT', 'Duplicate or unsafe JSON property.');
        result[key] = read(property.children![1]!);
      }
      return result;
    }
    return node.value;
  }
  return object(read(root));
}

function decodeBase64Url(value: string): Buffer {
  assert(/^[A-Za-z0-9_-]+$/u.test(value), 'VC_FORMAT', 'JWS parts must be nonempty unpadded base64url.');
  const bytes = Buffer.from(value, 'base64url');
  assert(bytes.toString('base64url') === value, 'VC_FORMAT', 'JWS parts must use canonical base64url.');
  return bytes;
}

function decodeSignatureHex(signatureBytes: Buffer): string {
  if (signatureBytes.length === 128) {
    const ascii = signatureBytes.toString('utf8');
    if (/^[0-9a-fA-F]{128}$/u.test(ascii)) return ascii.toLowerCase();
  }
  return signatureBytes.toString('hex');
}

function parseCompactJws(raw: string) {
  assert(Buffer.byteLength(raw) <= MAX_INPUT_BYTES, 'VC_FORMAT', 'Credential input exceeds 1 MiB.');
  let envelope: Record<string, unknown> | undefined;
  let jws = raw.trim();
  if (jws.startsWith('{')) {
    const parsed = parseStrictJson(jws);
    assert(!('credentialRequest' in parsed) && !('verifiableCredential' in parsed), 'VC_FORMAT', 'Wallet VP is not supported by credential verification.');
    assert(vcEnvelopeSchema.safeParse(parsed).success, 'VC_FORMAT', 'Expected a valid proof.jwt credential envelope.');
    envelope = parsed;
    jws = text(object(envelope.proof).jwt, 'proof.jwt');
  }
  const segments = jws.split('.');
  assert(segments.length === 3, 'VC_FORMAT', 'Expected a three-part compact JWS.');
  const header = parseStrictJson(new TextDecoder('utf-8', { fatal: true }).decode(decodeBase64Url(segments[0]!)));
  const payload = parseStrictJson(new TextDecoder('utf-8', { fatal: true }).decode(decodeBase64Url(segments[1]!)));
  const signatureBytes = decodeBase64Url(segments[2]!);
  assert(
    (header.alg === 'ED25519' || header.alg === 'SM2') &&
    Object.keys(header).every((key) => ['alg', 'typ', 'kid'].includes(key)) &&
    ['typ', 'kid'].every((key) => header[key] === undefined || (typeof header[key] === 'string' && header[key].length > 0)),
    'VC_FORMAT',
    'Only explicit ED25519 or SM2 JWS headers with optional typ/kid are supported.'
  );
  return { envelope, segments, header: header as { alg: 'ED25519' | 'SM2'; typ?: string; kid?: string }, payload, signatureHex: decodeSignatureHex(signatureBytes) };
}

function checkEnvelopeConsistency(envelope: Record<string, unknown>, payload: Record<string, unknown>): void {
  const fields: Array<[string, unknown, unknown]> = [
    ['@context', envelope['@context'], payload['@context']],
    ['type', envelope.type, payload.type],
    ['issuer.id', object(envelope.issuer).id, payload.issuer],
    ['issuanceDate', envelope.issuanceDate, payload.issuanceDate],
    ['validBefore', envelope.validBefore, payload.validBefore],
    ['credentialSubject', envelope.credentialSubject, payload.credentialSubject]
  ];
  for (const [name, envValue, payloadValue] of fields) {
    if (envValue !== undefined) {
      assert(isDeepStrictEqual(envValue, payloadValue), 'VC_FORMAT', `Envelope field ${name} does not match the signed JWS payload.`);
    }
  }
}

function hasDisclosureFields(subject: Record<string, unknown>): boolean {
  return Object.entries(subject).some(([key, value]) =>
    key !== 'id' && value !== null && typeof value === 'object' && !Array.isArray(value) && Object.hasOwn(value, 'hash')
  );
}

function normalizeKeyType(value: string): 'ED25519' | 'SM2' | undefined {
  const normalized = value.replaceAll('-', '').toUpperCase();
  if (normalized === 'ED25519') return 'ED25519';
  if (normalized === 'SM2') return 'SM2';
  return undefined;
}

export function extractAuthorizedIssuerKeys(issuerBid: string, document: IssuerDidDocument): string[] {
  const parsed = ddoSchema.safeParse(document);
  if (!parsed.success || parsed.data.id !== issuerBid) return [];
  const auth = parsed.data.authentication;
  const keys: string[] = [];
  for (const entry of parsed.data.publicKey ?? []) {
    if (entry.controller !== issuerBid || entry.publicKeyHex.length === 0) continue;
    if (auth !== undefined && !auth.includes(entry.id)) continue;
    const algorithm = normalizeKeyType(entry.type);
    if (!algorithm) continue;
    try {
      const cryptoType = algorithm === 'SM2' ? encryption.CRYPTO_SM2 : encryption.CRYPTO_ED25519;
      let encodedKey: string | undefined;
      try {
        publicIdentity(entry.publicKeyHex);
        if (encryption.getCryptoTypeFromPubKey(entry.publicKeyHex) === cryptoType) {
          encodedKey = entry.publicKeyHex;
        }
      } catch {
        encodedKey = encryption.rawToEncPublicKey(entry.publicKeyHex, cryptoType);
      }
      if (encodedKey) keys.push(encodedKey);
    } catch {
      // Ignore malformed raw keys in DDO rather than crashing other valid entries.
    }
  }
  return keys;
}

function strictVerifyWithKey(signingInput: string, signatureHex: string, alg: 'ED25519' | 'SM2', publicKey: string): boolean {
  try {
    publicIdentity(publicKey);
    const cryptoType = encryption.getCryptoTypeFromPubKey(publicKey);
    if (alg === 'ED25519' && cryptoType !== encryption.CRYPTO_ED25519) return false;
    if (alg === 'SM2' && cryptoType !== encryption.CRYPTO_SM2) return false;
    const messageHex = Buffer.from(signingInput, 'utf8').toString('hex');
    return verifySignature(messageHex, signatureHex, publicKey);
  } catch {
    return false;
  }
}

function isWithinValidityWindow(issuanceDate: string, validBefore: string | undefined, now: Date): boolean {
  const issuedMs = Date.parse(issuanceDate);
  if (Number.isNaN(issuedMs) || issuedMs > now.getTime()) return false;
  if (validBefore === undefined) return true;
  const expiresMs = Date.parse(validBefore);
  return !Number.isNaN(expiresMs) && now.getTime() < expiresMs;
}

async function checkIssuerTrust(
  issuerBid: string,
  metadataReader: ChainMetadataReader | undefined,
  contracts?: { iam?: string; tds?: string }
): Promise<{ state: VerificationCheckState; reason?: string }> {
  if (!metadataReader) return { state: 'failed', reason: 'Issuer trust metadata reader is required.' };
  const iamAddress = contracts?.iam ?? BID_CONTRACT_ADDRESSES.IAM;
  const tdsAddress = contracts?.tds ?? BID_CONTRACT_ADDRESSES.TDS;
  try {
    const adminsEntries = await metadataReader.get(iamAddress, 'admins');
    const adminsEntry = adminsEntries.find((entry) => entry.key === 'admins');
    if (adminsEntry !== undefined) {
      let parsedAdmins: unknown;
      try { parsedAdmins = JSON.parse(adminsEntry.value); }
      catch { return { state: 'failed', reason: 'IAM admins metadata is not valid JSON.' }; }
      const validated = adminListSchema.safeParse(parsedAdmins);
      if (!validated.success) return { state: 'failed', reason: 'IAM admins metadata must be an array of BIDs.' };
      if (validated.data.includes(issuerBid)) return { state: 'passed' };
    }
    const issuerKey = `issuer_${issuerBid}`;
    const tdsEntries = await metadataReader.get(tdsAddress, issuerKey);
    if (tdsEntries.some((entry) => entry.key === issuerKey)) return { state: 'passed' };
    return { state: 'failed', reason: 'Issuer is not registered in IAM admins or TDS issuer registry.' };
  } catch {
    return { state: 'failed', reason: 'Issuer trust lookup failed.' };
  }
}

async function checkRevocationStatus(
  revocationUrl: string | undefined,
  credentialId: string,
  issuerBid: string,
  transport?: Transport
): Promise<{ state: VerificationCheckState; revoked?: boolean; reason?: string }> {
  if (!revocationUrl) return { state: 'failed', reason: 'Explicit revocationUrl is required (no default node fallback).' };
  let targetUrl: URL;
  try {
    const parsed = new URL(revocationUrl);
    if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.search || parsed.hash) {
      return { state: 'failed', reason: 'revocationUrl must be a clean HTTPS base URL.' };
    }
    const base = parsed.href.endsWith('/') ? parsed.href : `${parsed.href}/`;
    targetUrl = new URL(`api/cred/vc/revoked/${encodeURIComponent(credentialId)}`, base);
  } catch {
    return { state: 'failed', reason: 'revocationUrl is not a valid URL.' };
  }
  try {
    const http = new Http(transport, 15000);
    const body = await http.data(targetUrl, 'GET');
    const envelope = revocationEnvelopeSchema.safeParse(body);
    if (!envelope.success) return { state: 'failed', reason: 'Revocation endpoint returned an invalid response structure.' };
    if (envelope.data.data.id !== undefined && envelope.data.data.id !== credentialId) {
      return { state: 'failed', reason: 'Revocation response credential id mismatch.' };
    }
    const responseIssuer = envelope.data.data.issuer ?? envelope.data.data.issuerBid;
    if (responseIssuer !== undefined && responseIssuer !== issuerBid) {
      return { state: 'failed', reason: 'Revocation response issuer mismatch.' };
    }
    if (envelope.data.data.revoked) {
      return { state: 'failed', revoked: true, reason: 'Credential has been revoked.' };
    }
    return { state: 'passed', revoked: false };
  } catch {
    return { state: 'failed', reason: 'Revocation check request failed.' };
  }
}

export async function verifyDidCredential(input: VerifyDidCredentialInput): Promise<Result> {
  const checks: Record<string, VerificationCheckState> = {
    format: 'skipped',
    issuerAuthorization: 'skipped',
    issuerSignature: 'skipped',
    issuerTrust: 'skipped',
    validity: 'skipped',
    revocation: 'skipped',
    holderPossession: 'skipped',
    disclosure: 'skipped'
  };
  const reasons: string[] = [];
  const warnings = [
    'Credential verification covers format, issuer authorization/signature, issuer trust, validity window, and revocation status. Holder proof-of-possession, anti-replay, and selective disclosure must be verified under their separate protocols.'
  ];

  let parsed: ReturnType<typeof parseCompactJws>;
  let payload: z.infer<typeof vcPayloadSchema>;
  try {
    parsed = parseCompactJws(input.credential);
    if (parsed.envelope) checkEnvelopeConsistency(parsed.envelope, parsed.payload);
    const validated = vcPayloadSchema.safeParse(parsed.payload);
    assert(validated.success && validated.data.type.includes('VerifiableCredential'), 'VC_FORMAT', 'Payload is not a valid Astron VerifiableCredential.');
    payload = validated.data;
    assert(
      payload.parseType === undefined && !hasDisclosureFields(payload.credentialSubject),
      'VC_DISCLOSURE_SEPARATE',
      'Selective disclosure credentials must be verified via verifySelectiveDisclosureCredential.'
    );
    checks.format = 'passed';
  } catch (error) {
    checks.format = 'failed';
    const code = error instanceof ToolError ? error.code : 'VC_FORMAT';
    const message = error instanceof ToolError ? error.message : 'Invalid credential format.';
    return {
      status: 'failed',
      data: { verified: false, checks, reasons: [message] },
      warnings,
      error: { code, message }
    };
  }

  // 1. Issuer authorization & strict signature check (no algorithm fallback).
  let candidateKeys: string[] = [];
  if (input.issuerDocumentReader) {
    try {
      const doc = await input.issuerDocumentReader.get(payload.issuer);
      if (doc) {
        candidateKeys = extractAuthorizedIssuerKeys(payload.issuer, doc);
        checks.issuerAuthorization = candidateKeys.length > 0 ? 'passed' : 'failed';
        if (candidateKeys.length === 0) reasons.push('No authorized ED25519/SM2 issuer key found in issuer DID document.');
      } else {
        checks.issuerAuthorization = 'failed';
        reasons.push('Issuer DID document was not found.');
      }
    } catch {
      checks.issuerAuthorization = 'failed';
      reasons.push('Issuer DID document lookup failed.');
    }
  } else if (input.issuerPublicKeys && input.issuerPublicKeys.length > 0) {
    candidateKeys = input.issuerPublicKeys;
    checks.issuerAuthorization = 'passed';
  } else {
    checks.issuerAuthorization = 'failed';
    reasons.push('No issuerDocumentReader or authorized issuerPublicKeys provided.');
  }

  if (checks.issuerAuthorization === 'passed') {
    const signingInput = `${parsed.segments[0]}.${parsed.segments[1]}`;
    const matched = candidateKeys.some((key) => strictVerifyWithKey(signingInput, parsed.signatureHex, parsed.header.alg, key));
    checks.issuerSignature = matched ? 'passed' : 'failed';
    if (!matched) reasons.push('Strict issuer signature verification failed (no algorithm fallback attempted).');
  } else {
    checks.issuerSignature = 'failed';
  }

  // 2. Issuer trust (IAM admins / TDS issuer_<bid>).
  const trust = await checkIssuerTrust(payload.issuer, input.metadataReader, input.contracts);
  checks.issuerTrust = trust.state;
  if (trust.reason) reasons.push(trust.reason);

  // 3. Validity window.
  const now = input.now ?? new Date();
  checks.validity = isWithinValidityWindow(payload.issuanceDate, payload.validBefore, now) ? 'passed' : 'failed';
  if (checks.validity === 'failed') reasons.push('Credential is outside its validity window.');

  // 4. Revocation check (fail-closed, explicit URL only).
  const revocation = await checkRevocationStatus(input.revocationUrl, payload.id, payload.issuer, input.transport);
  checks.revocation = revocation.state;
  if (revocation.reason) reasons.push(revocation.reason);

  const verified =
    checks.format === 'passed' &&
    checks.issuerAuthorization === 'passed' &&
    checks.issuerSignature === 'passed' &&
    checks.issuerTrust === 'passed' &&
    checks.validity === 'passed' &&
    checks.revocation === 'passed';

  return {
    status: verified ? 'ok' : 'failed',
    data: {
      verified,
      credentialId: payload.id,
      issuer: payload.issuer,
      subjectId: payload.credentialSubject.id,
      algorithm: parsed.header.alg,
      ...(revocation.revoked !== undefined ? { revoked: revocation.revoked } : {}),
      checks,
      reasons
    },
    warnings,
    ...(verified
      ? {}
      : {
          error: {
            code: revocation.revoked ? 'VC_REVOKED' : 'VC_VERIFICATION_FAILED',
            message: reasons[0] ?? 'Credential verification failed.'
          }
        })
  };
}

export async function verifyHolderPresentation(input: HolderPresentationInput): Promise<Result> {
  const checks: Record<string, VerificationCheckState> = {
    format: 'skipped',
    holderBinding: 'skipped',
    holderSignature: 'skipped',
    challenge: 'skipped',
    domain: 'skipped',
    freshness: 'skipped',
    antiReplay: 'skipped',
    credentialBinding: 'skipped'
  };
  const reasons: string[] = [];

  let parsed: ReturnType<typeof parseCompactJws>;
  let payload: z.infer<typeof holderPresentationPayloadSchema>;
  try {
    parsed = parseCompactJws(input.presentation);
    assert(!parsed.envelope, 'VP_FORMAT', 'Holder presentation must be a compact JWS.');
    const validated = holderPresentationPayloadSchema.safeParse(parsed.payload);
    assert(validated.success, 'VP_FORMAT', 'Holder presentation payload does not match AstronHolderPresentation schema.');
    payload = validated.data;
    checks.format = 'passed';
  } catch (error) {
    checks.format = 'failed';
    const message = error instanceof ToolError ? error.message : 'Invalid holder presentation format.';
    return { status: 'failed', data: { verified: false, checks, reasons: [message] }, error: { code: 'VP_FORMAT', message } };
  }

  try {
    const derived = publicIdentity(input.holderPublicKey);
    checks.holderBinding = derived.address === payload.holder ? 'passed' : 'failed';
    if (checks.holderBinding === 'failed') reasons.push('Holder public key does not match presentation holder BID.');
  } catch {
    checks.holderBinding = 'failed';
    reasons.push('Invalid holder public key.');
  }

  if (checks.holderBinding === 'passed') {
    const signingInput = `${parsed.segments[0]}.${parsed.segments[1]}`;
    checks.holderSignature = strictVerifyWithKey(signingInput, parsed.signatureHex, parsed.header.alg, input.holderPublicKey) ? 'passed' : 'failed';
    if (checks.holderSignature === 'failed') reasons.push('Holder presentation signature verification failed.');
  } else {
    checks.holderSignature = 'failed';
  }

  checks.challenge = payload.challenge === input.expectedChallenge ? 'passed' : 'failed';
  if (checks.challenge === 'failed') reasons.push('Presentation challenge mismatch.');

  checks.domain = payload.domain === input.expectedDomain ? 'passed' : 'failed';
  if (checks.domain === 'failed') reasons.push('Presentation domain mismatch.');

  const now = input.now ?? new Date();
  const skew = input.maxClockSkewMs ?? 0;
  const issuedMs = Date.parse(payload.issuedAt);
  const expiresMs = Date.parse(payload.expiresAt);
  const fresh =
    !Number.isNaN(issuedMs) &&
    !Number.isNaN(expiresMs) &&
    expiresMs > issuedMs &&
    issuedMs <= now.getTime() + skew &&
    now.getTime() - skew < expiresMs;
  checks.freshness = fresh ? 'passed' : 'failed';
  if (!fresh) reasons.push('Presentation is expired or not yet valid.');

  if (input.expectedCredentialIds && input.expectedCredentialIds.length > 0) {
    const presented = new Set(payload.credentialIds);
    const bound = input.expectedCredentialIds.every((id) => presented.has(id));
    checks.credentialBinding = bound ? 'passed' : 'failed';
    if (!bound) reasons.push('Presentation does not bind all expected credential IDs.');
  } else {
    checks.credentialBinding = 'passed';
  }

  const preReplayOk =
    checks.format === 'passed' &&
    checks.holderBinding === 'passed' &&
    checks.holderSignature === 'passed' &&
    checks.challenge === 'passed' &&
    checks.domain === 'passed' &&
    checks.freshness === 'passed' &&
    checks.credentialBinding === 'passed';

  if (preReplayOk) {
    if (!input.consumeNonce) {
      checks.antiReplay = 'failed';
      reasons.push('An anti-replay consumeNonce callback is required.');
    } else {
      try {
        const freshNonce = await input.consumeNonce(payload.nonce);
        checks.antiReplay = freshNonce ? 'passed' : 'failed';
        if (!freshNonce) reasons.push('Presentation nonce was already consumed (replay detected).');
      } catch {
        checks.antiReplay = 'failed';
        reasons.push('Anti-replay nonce check failed.');
      }
    }
  } else {
    checks.antiReplay = 'skipped';
  }

  const verified = preReplayOk && checks.antiReplay === 'passed';
  return {
    status: verified ? 'ok' : 'failed',
    data: {
      verified,
      holder: payload.holder,
      credentialIds: payload.credentialIds,
      nonce: payload.nonce,
      checks,
      reasons
    },
    ...(verified ? {} : { error: { code: checks.antiReplay === 'failed' ? 'VP_REPLAY' : 'VP_VERIFICATION_FAILED', message: reasons[0] ?? 'Holder presentation verification failed.' } })
  };
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`).join(',')}}`;
}

export function verifySelectiveDisclosureCredential(input: SelectiveDisclosureInput): Result {
  const checks: Record<string, VerificationCheckState> = {
    format: 'skipped',
    profile: 'skipped',
    commitments: 'skipped',
    hashOnlySignature: 'skipped'
  };
  const reasons: string[] = [];

  let parsed: ReturnType<typeof parseCompactJws>;
  let payload: z.infer<typeof vcPayloadSchema>;
  try {
    parsed = parseCompactJws(input.credential);
    if (parsed.envelope) checkEnvelopeConsistency(parsed.envelope, parsed.payload);
    const validated = vcPayloadSchema.safeParse(parsed.payload);
    assert(validated.success && validated.data.type.includes('VerifiableCredential'), 'VC_FORMAT', 'Payload is not a valid VerifiableCredential.');
    payload = validated.data;
    checks.format = 'passed';
  } catch (error) {
    checks.format = 'failed';
    const message = error instanceof ToolError ? error.message : 'Invalid selective disclosure credential format.';
    return { status: 'failed', data: { verified: false, checks, reasons: [message] }, error: { code: 'VC_FORMAT', message } };
  }

  const parseType = payload.parseType;
  let expectedAlg: 'ED25519' | 'SM2';
  let hashAlg: 'SHA-256' | 'SM3';
  if (parseType === 'sel-disclose-ED25519') {
    expectedAlg = 'ED25519';
    hashAlg = 'SHA-256';
  } else if (parseType === 'sel-disclose-SM2') {
    expectedAlg = 'SM2';
    hashAlg = 'SM3';
  } else {
    checks.profile = 'failed';
    const message = 'Selective disclosure requires explicit parseType sel-disclose-ED25519 or sel-disclose-SM2.';
    return { status: 'failed', data: { verified: false, checks, reasons: [message] }, error: { code: 'VC_DISCLOSURE_PROFILE', message } };
  }

  if (parsed.header.alg !== expectedAlg) {
    checks.profile = 'failed';
    const message = `Header alg ${parsed.header.alg} does not match parseType ${parseType}.`;
    return { status: 'failed', data: { verified: false, checks, reasons: [message] }, error: { code: 'VC_DISCLOSURE_PROFILE', message } };
  }
  if (hashAlg === 'SM3' && !input.sm3Hash) {
    checks.profile = 'failed';
    const message = 'SM3 hash implementation must be provided for sel-disclose-SM2 verification.';
    return { status: 'failed', data: { verified: false, checks, reasons: [message] }, error: { code: 'VC_DISCLOSURE_SM3_REQUIRED', message } };
  }
  checks.profile = 'passed';

  const hashOnlySubject: Record<string, unknown> = {};
  const disclosedFields: string[] = [];
  const hiddenFields: string[] = [];
  let commitmentsOk = true;

  for (const [key, raw] of Object.entries(payload.credentialSubject)) {
    if (key === 'id') {
      hashOnlySubject.id = raw;
      continue;
    }
    const field = disclosureFieldSchema.safeParse(raw);
    if (!field.success) {
      commitmentsOk = false;
      reasons.push(`Field credentialSubject.${key} is not a valid disclosure commitment object.`);
      break;
    }
    hashOnlySubject[key] = { hash: field.data.hash };
    if (field.data.value !== undefined) {
      if (field.data.salt === undefined) {
        commitmentsOk = false;
        reasons.push(`Disclosed field credentialSubject.${key} is missing salt.`);
        break;
      }
      const preimage = field.data.value + field.data.salt;
      const digest = hashAlg === 'SHA-256'
        ? createHash('sha256').update(preimage, 'utf8').digest('hex')
        : input.sm3Hash!(preimage);
      if (digest !== field.data.hash) {
        commitmentsOk = false;
        reasons.push(`Commitment hash mismatch for disclosed field credentialSubject.${key}.`);
        break;
      }
      disclosedFields.push(key);
    } else {
      hiddenFields.push(key);
    }
  }

  checks.commitments = commitmentsOk ? 'passed' : 'failed';
  if (commitmentsOk) {
    const hashOnlyPayload = { ...parsed.payload, credentialSubject: hashOnlySubject };
    const canonicalPayloadPart = Buffer.from(canonicalJson(hashOnlyPayload), 'utf8').toString('base64url');
    const signingInput = `${parsed.segments[0]}.${canonicalPayloadPart}`;
    const sigValid = strictVerifyWithKey(signingInput, parsed.signatureHex, expectedAlg, input.issuerPublicKey);
    checks.hashOnlySignature = sigValid ? 'passed' : 'failed';
    if (!sigValid) reasons.push('Strict hash-only issuer signature verification failed.');
  } else {
    checks.hashOnlySignature = 'skipped';
  }

  const verified =
    checks.format === 'passed' &&
    checks.profile === 'passed' &&
    checks.commitments === 'passed' &&
    checks.hashOnlySignature === 'passed';

  return {
    status: verified ? 'ok' : 'failed',
    data: {
      verified,
      parseType,
      disclosedFields,
      hiddenFields,
      checks,
      reasons
    },
    warnings: ['Selective disclosure verification only validates commitment hashes and the hash-only issuer signature. Issuer trust, validity window, revocation, and holder possession remain separate checks.'],
    ...(verified ? {} : { error: { code: 'VC_DISCLOSURE_FAILED', message: reasons[0] ?? 'Selective disclosure verification failed.' } })
  };
}

function assertBopResponseOk(response: Record<string, unknown>, code: string, message: string): void {
  assert(response.success !== false, code, message);
  const status = response.error_code !== undefined ? response.error_code : response.errorCode;
  assert(status === 0 || status === 0n, code, message);
}

function extractQueryResultValue(result: unknown): string | undefined {
  if (typeof result === 'string') {
    const parsed = parseStrictJson(result);
    return typeof parsed.value === 'string' ? parsed.value : undefined;
  }
  if (result !== null && typeof result === 'object' && !Array.isArray(result)) {
    const value = (result as Record<string, unknown>).value;
    return typeof value === 'string' ? value : undefined;
  }
  return undefined;
}

export function createBopIssuerDocumentReader(
  bop: Pick<Bop, 'callContract'>,
  contractAddress: string = BID_CONTRACT_ADDRESSES.DDO
): IssuerDocumentReader {
  assert(validateAddress(contractAddress), 'INPUT', 'DDO contract address must be a valid BID.');
  return {
    async get(issuerBid: string): Promise<IssuerDidDocument | undefined> {
      assert(validateAddress(issuerBid), 'INPUT', 'Issuer BID is invalid.');
      const raw = object(await bop.callContract({
        contract_address: contractAddress,
        input: JSON.stringify({ method: 'queryBid', params: { id: issuerBid } })
      }));
      assertBopResponseOk(raw, 'DDO_QUERY', 'BOP DDO queryBid failed.');
      const result = object(raw.result);
      const queryRets = Array.isArray(result.query_rets)
        ? result.query_rets
        : Array.isArray(result.queryRets)
          ? result.queryRets
          : undefined;
      assert(queryRets && queryRets.length > 0, 'DDO_QUERY', 'BOP DDO queryBid returned empty query_rets.');
      const first = object(queryRets[0]);
      if (first.error !== undefined && first.error !== null) {
        const errObj = typeof first.error === 'object' ? (first.error as Record<string, unknown>) : undefined;
        const errData = errObj?.data;
        const errText = typeof errData === 'string' ? errData : errData === undefined ? '' : JSON.stringify(errData);
        if (errText.startsWith('10706')) return undefined;
        throw new ToolError('DDO_QUERY', 'DDO queryBid returned a contract error.');
      }
      const rawValue = extractQueryResultValue(first.result);
      assert(rawValue !== undefined && rawValue.length > 0, 'DDO_QUERY', 'DDO queryBid returned no document value.');
      const parsed = ddoSchema.safeParse(parseStrictJson(rawValue));
      assert(parsed.success, 'DDO_QUERY', 'DDO queryBid returned an invalid DID document.');
      return parsed.data;
    }
  };
}

export function createBopChainMetadataReader(bop: Pick<Bop, 'read'>): ChainMetadataReader {
  return {
    async get(address: string, key: string): Promise<MetadataEntry[]> {
      assert(validateAddress(address), 'INPUT', 'Contract address must be a valid BID.');
      text(key, 'key');
      const raw = object(await bop.read('getAccountMetaData', { address, key }));
      assertBopResponseOk(raw, 'METADATA_QUERY', 'BOP getAccountMetaData failed.');
      const result = raw.result;
      if (result === null || result === undefined) return [];
      let candidates: unknown[];
      if (Array.isArray(result)) {
        candidates = result;
      } else if (typeof result === 'object') {
        const rec = result as Record<string, unknown>;
        if (Array.isArray(rec.metadatas)) {
          candidates = rec.metadatas;
        } else if (Object.keys(rec).length === 0) {
          return [];
        } else {
          candidates = Object.values(rec);
        }
      } else {
        throw new ToolError('METADATA_QUERY', 'BOP getAccountMetaData returned an unsupported result shape.');
      }
      return candidates.map((entry) => {
        const parsed = metadataEntrySchema.safeParse(entry);
        assert(parsed.success, 'METADATA_QUERY', 'BOP getAccountMetaData returned a malformed metadata entry.');
        return { key: parsed.data.key, value: parsed.data.value };
      });
    }
  };
}
