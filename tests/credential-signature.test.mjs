import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import encryption from '@caict-bif/bif-encryption';
import { checkCredentialSignature, checkCredentialSignatureFile } from '../dist/credential.js';

const part = (value) => Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url');
function identity(algorithm = 'ED25519', seed = 21) {
  return encryption.privateKeyManagerByKey(encryption.getEncPrivateKeyByRaw(Array(32).fill(seed), algorithm === 'ED25519' ? encryption.CRYPTO_ED25519 : encryption.CRYPTO_SM2));
}
const key = identity();
const payload = {
  '@context': ['https://www.w3.org/2018/credentials/v1'], id: 'SECRET_CANARY_credential', type: ['VerifiableCredential'],
  issuer: key.encAddress, issuanceDate: '2026-01-01T00:00:00Z', validBefore: '2027-01-01T00:00:00Z',
  credentialSubject: { id: 'SECRET_CANARY_holder', SECRET_CANARY_business: 'SECRET_CANARY_value' }
};
function sign(value = payload, header = { alg: 'ED25519' }, signer = key) {
  const message = `${part(header)}.${part(value)}`;
  return `${message}.${Buffer.from(encryption.sign(Buffer.from(message).toString('hex'), signer.encPrivateKey), 'hex').toString('base64url')}`;
}
function envelope(jwt = sign()) {
  return { ...structuredClone(payload), issuer: { id: payload.issuer }, proof: { jwt } };
}
function privateResult(result) {
  assert.ok(!JSON.stringify(result).includes('SECRET_CANARY'));
  assert.ok(!('verified' in (result.data ?? {})));
  if (result.data?.verification === 'incomplete') {
    assert.equal(result.data.conclusion, 'indeterminate');
    for (const check of ['issuerKeyBinding', 'issuerTrust', 'validity', 'revocation', 'holderPossession', 'disclosure']) assert.equal(result.data.checks[check], 'not_performed');
  }
}
async function directory(t) {
  const path = await mkdtemp(join(tmpdir(), 'astron-signature-'));
  t.after(() => rm(path, { recursive: true, force: true }));
  return path;
}

for (const algorithm of ['ED25519', 'SM2']) test(`${algorithm} original-byte JWS signature passes without a credential-validity conclusion`, () => {
  const signer = identity(algorithm);
  const signed = sign({ ...payload, issuer: signer.encAddress }, { alg: algorithm }, signer);
  const result = checkCredentialSignature(signed, signer.encPublicKey);
  assert.equal(result.status, 'ok');
  assert.equal(result.data.checks.signatureAgainstProvidedKey, 'passed');
  assert.equal(result.data.verification, 'incomplete');
  privateResult(result);
});

test('consistent display envelope can pass signature checking without echoing values', () => {
  const result = checkCredentialSignature(JSON.stringify(envelope()), key.encPublicKey);
  assert.equal(result.status, 'ok');
  assert.equal(result.data.format, 'proof.jwt');
  assert.equal(result.data.envelopeConsistency.status, 'consistent');
  privateResult(result);
});

test('changed payload, signature, or supplied key fails the requested signature check, not issuer trust', () => {
  const signed = sign();
  const segments = signed.split('.');
  const signature = Buffer.from(segments[2], 'base64url');
  signature[0] ^= 1;
  for (const [content, publicKey] of [
    [`${segments[0]}.${part({ ...payload, id: 'SECRET_CANARY_tampered' })}.${segments[2]}`, key.encPublicKey],
    [`${segments[0]}.${segments[1]}.${signature.toString('base64url')}`, key.encPublicKey],
    [signed, identity('ED25519', 22).encPublicKey],
    [`${segments[0]}.${segments[1]}.AQ`, key.encPublicKey]
  ]) {
    const result = checkCredentialSignature(content, publicKey);
    assert.equal(result.status, 'failed');
    assert.equal(result.error.code, 'VC_SIGNATURE_MISMATCH');
    assert.equal(result.data.checks.signatureAgainstProvidedKey, 'failed');
    privateResult(result);
  }
});

test('verification does not reserialize the JSON, round numbers or normalize whitespace', () => {
  const source = JSON.stringify(payload).replace('"id":"SECRET_CANARY_credential"', '"id" : "SECRET_CANARY_credential"').replace('"credentialSubject":{', '"score":9007199254740993.123456789,"credentialSubject":{');
  const signed = sign(source);
  assert.equal(checkCredentialSignature(signed, key.encPublicKey).status, 'ok');
  const [header, , signature] = signed.split('.');
  const changed = source.replace('"id" : ', '"id":');
  assert.equal(checkCredentialSignature(`${header}.${part(changed)}.${signature}`, key.encPublicKey).error.code, 'VC_SIGNATURE_MISMATCH');
});

test('algorithm labels must match the actual key, without SDK lenient fallback', () => {
  for (const [header, signer] of [[{ alg: 'SM2' }, key], [{ alg: 'ED25519' }, identity('SM2')]]) {
    const result = checkCredentialSignature(sign(payload, header, signer), signer.encPublicKey);
    assert.equal(result.error.code, 'VC_SIGNATURE_ALGORITHM');
    assert.equal(result.data.checks.signatureAgainstProvidedKey, 'not_performed');
    privateResult(result);
  }
});

test('unsupported algorithms and JWS extensions are rejected without consulting embedded URLs or keys', () => {
  for (const header of [
    { alg: 'EdDSA' }, { alg: 'sm2' }, { alg: 'RS256' }, { alg: 'ED25519', crit: ['SECRET_CANARY_extension'] },
    { alg: 'ED25519', b64: false }, { alg: 'ED25519', jku: 'https://SECRET_CANARY.invalid/key' },
    { alg: 'ED25519', jwk: { kty: 'SECRET_CANARY_key' } }, { alg: 'ED25519', kid: 42 }, { alg: 'ED25519', typ: '' }
  ]) {
    const result = checkCredentialSignature(sign(payload, header), key.encPublicKey);
    assert.equal(result.error.code, 'VC_SIGNATURE_UNSUPPORTED');
    privateResult(result);
  }
  assert.equal(checkCredentialSignature(sign(payload, { alg: 'ED25519', typ: 'JWT', kid: 'https://SECRET_CANARY.invalid/ignored' }), key.encPublicKey).status, 'ok');
});

test('selective disclosure and unknown parseType are unsupported, not invalid signatures', () => {
  for (const value of [
    { ...payload, parseType: 'sel-disclose-ED25519' }, { ...payload, parseType: 'sel-disclose-SM2' },
    { ...payload, parseType: 'SECRET_CANARY_unknown' },
    { ...payload, credentialSubject: { id: 'SECRET_CANARY_holder', field: { hash: 'SECRET_CANARY_hash' } } },
    { ...payload, type: ['VerifiablePresentation'] }
  ]) {
    const result = checkCredentialSignature(sign(value), key.encPublicKey);
    assert.equal(result.error.code, 'VC_SIGNATURE_UNSUPPORTED');
    privateResult(result);
  }
});

test('a supplied key is not established as an issuer-authorized key even if it matches the issuer BID', () => {
  const result = checkCredentialSignature(sign(), key.encPublicKey);
  assert.equal(result.data.checks.issuerKeyBinding, 'not_performed');
  const differentIssuer = checkCredentialSignature(sign({ ...payload, issuer: identity('SM2').encAddress }), key.encPublicKey);
  assert.equal(differentIssuer.status, 'ok');
  assert.equal(differentIssuer.data.checks.issuerKeyBinding, 'not_performed');
  privateResult(differentIssuer);
});

test('expired and invalid date strings do not change an explicitly signature-only result', () => {
  for (const dates of [{ validBefore: '2000-01-01T00:00:00Z' }, { issuanceDate: 'SECRET_CANARY_not_date' }]) {
    const result = checkCredentialSignature(sign({ ...payload, ...dates }), key.encPublicKey);
    assert.equal(result.status, 'ok');
    assert.equal(result.data.checks.validity, 'not_performed');
    privateResult(result);
  }
});

test('invalid public keys and dependency errors are redacted', () => {
  for (const publicKey of ['SECRET_CANARY_invalid_key', '', key.encPrivateKey]) {
    const result = checkCredentialSignature(sign(), publicKey);
    assert.equal(result.error.code, 'VC_SIGNATURE_KEY');
    assert.ok(!JSON.stringify(result).includes(key.encPrivateKey));
    privateResult(result);
  }
});

test('display mismatches and malformed/duplicate/unsigned inputs never reach signature checking', () => {
  const display = envelope();
  display.credentialSubject.id = 'SECRET_CANARY_changed';
  const result = checkCredentialSignature(JSON.stringify(display), key.encPublicKey);
  assert.equal(result.error.code, 'VC_ENVELOPE_MISMATCH');
  assert.equal(result.data.verification, 'not_performed');
  for (const content of ['', sign(payload, { alg: 'none' }), `${part('{"alg":"ED25519","alg":"ED25519"}')}.${part(payload)}.AQ`, JSON.stringify({ verifiableCredential: [sign()] }), 'x'.repeat(1048577)]) {
    const malformed = checkCredentialSignature(content, key.encPublicKey);
    assert.equal(malformed.error.code, 'VC_FORMAT');
    privateResult(malformed);
  }
});

test('legacy base64url-of-hex signature is not silently reinterpreted as raw signature bytes', () => {
  const [header, body, signature] = sign().split('.');
  const legacy = part(Buffer.from(signature, 'base64url').toString('hex'));
  const result = checkCredentialSignature(`${header}.${body}.${legacy}`, key.encPublicKey);
  assert.equal(result.error.code, 'VC_SIGNATURE_MISMATCH');
  privateResult(result);
});

test('signature file reader bounds and redacts file errors', async (t) => {
  const dir = await directory(t);
  const file = join(dir, 'SECRET_CANARY_path.json');
  for (const value of [Buffer.from([0xff]), 'x'.repeat(1048577)]) {
    await writeFile(file, value);
    const result = await checkCredentialSignatureFile(file, key.encPublicKey);
    assert.equal(result.error.code, 'VC_FORMAT');
    privateResult(result);
  }
  for (const path of [dir, join(dir, 'SECRET_CANARY_missing')]) {
    const result = await checkCredentialSignatureFile(path, key.encPublicKey);
    assert.equal(result.error.code, 'VC_FORMAT');
    assert.ok(!JSON.stringify(result).includes(dir));
    privateResult(result);
  }
});

test('CLI signature checking stays offline, does not modify files or disclose credential values', async (t) => {
  const dir = await directory(t);
  const file = join(dir, 'credential with spaces.json');
  const input = join(dir, 'input.json');
  const content = JSON.stringify(envelope());
  const request = JSON.stringify({ file, publicKey: key.encPublicKey });
  await writeFile(file, content);
  await writeFile(input, request);
  const code = `globalThis.fetch = () => { throw new Error('NETWORK_FORBIDDEN'); }; const { main } = await import('./dist/cli.js'); console.log(JSON.stringify(await main(['did', 'signature', '--input', ${JSON.stringify(input)}])));`;
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', code], { encoding: 'utf8', cwd: new URL('../', import.meta.url) });
  assert.equal(child.status, 0, child.stderr);
  assert.equal(child.stderr, '');
  const result = JSON.parse(child.stdout);
  assert.equal(result.data.checks.signatureAgainstProvidedKey, 'passed');
  assert.equal(await readFile(file, 'utf8'), content);
  assert.equal(await readFile(input, 'utf8'), request);
  privateResult(result);
});

test('real CLI distinguishes matching, wrong-key, unsupported and forbidden-input requests', async (t) => {
  const dir = await directory(t);
  const file = join(dir, 'credential.json');
  const input = join(dir, 'input.json');
  for (const [content, values, exit, error] of [
    [sign(), { publicKey: key.encPublicKey }, 0, undefined],
    [sign(), { publicKey: identity('ED25519', 22).encPublicKey }, 1, 'VC_SIGNATURE_MISMATCH'],
    [sign(payload, { alg: 'EdDSA' }), { publicKey: key.encPublicKey }, 1, 'VC_SIGNATURE_UNSUPPORTED'],
    [sign(), { publicKey: key.encPublicKey, privateKey: 'SECRET_CANARY_forbidden' }, 1, 'SECRET_INPUT'],
    [sign(), { publicKey: key.encPublicKey, extra: 'SECRET_CANARY_forbidden' }, 1, 'INPUT']
  ]) {
    await writeFile(file, content);
    await writeFile(input, JSON.stringify({ file, ...values }));
    const child = spawnSync(process.execPath, ['scripts/astron.mjs', 'did', 'signature', '--input', input], { encoding: 'utf8', cwd: new URL('../', import.meta.url) });
    assert.equal(child.status, exit, child.stderr);
    assert.equal(child.stderr, '');
    const result = JSON.parse(child.stdout);
    assert.equal(result.error?.code, error);
    privateResult(result);
  }
});
