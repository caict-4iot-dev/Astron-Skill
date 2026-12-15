import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { inspectCredential, inspectCredentialFile } from '../dist/credential.js';

const payload = {
  '@context': ['https://www.w3.org/2018/credentials/v1'], id: 'SECRET_CANARY_credential',
  type: ['VerifiableCredential'], issuer: 'did:bid:syntheticIssuer', issuanceDate: '2026-01-01T00:00:00Z',
  validBefore: '2027-01-01T00:00:00Z', credentialSubject: { id: 'SECRET_CANARY_holder', name: 'SECRET_CANARY_business', score: 42 }
};
const part = (value) => Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url');
const jws = (value = payload, header = { alg: 'ED25519' }) => `${part(header)}.${part(value)}.AQ`;
const envelope = () => ({ ...structuredClone(payload), issuer: { id: payload.issuer }, proof: { jwt: jws() } });
async function directory(t) {
  const dir = await mkdtemp(join(tmpdir(), 'astron-credential-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

test('compact credential inspection is explicitly not verification and does not disclose field values', () => {
  const result = inspectCredential(jws());
  assert.equal(result.status, 'ok');
  assert.equal(result.data.format, 'compact-jws');
  assert.equal(result.data.verification, 'not_performed');
  assert.equal(result.data.summary.subjectFieldCount, 3);
  assert.equal(result.data.envelopeConsistency.status, 'not_present');
  assert.ok(!JSON.stringify(result).includes('SECRET_CANARY'));
  assert.match(result.warnings.join(' '), /no signature/u);
});
test('envelope consistency ignores object key order, but not array order or values', () => {
  const value = envelope();
  value.credentialSubject = { score: 42, name: 'SECRET_CANARY_business', id: 'SECRET_CANARY_holder' };
  assert.equal(inspectCredential(JSON.stringify(value)).data.envelopeConsistency.status, 'consistent');
  value.credentialSubject.name = 'different';
  const result = inspectCredential(JSON.stringify(value));
  assert.equal(result.status, 'failed');
  assert.equal(result.error.code, 'VC_ENVELOPE_MISMATCH');
  assert.deepEqual(result.data.envelopeConsistency.mismatches, ['credentialSubject']);
  assert.ok(!JSON.stringify(result).includes('SECRET_CANARY'));
});
for (const field of ['@context', 'type', 'id', 'issuanceDate', 'validBefore', 'templateId', 'revocationId', 'parseType', 'issuer.id']) test(`envelope ${field} mismatch is reported without values`, () => {
  const value = envelope();
  if (field === 'issuer.id') value.issuer.id = 'other';
  else value[field] = Array.isArray(value[field]) ? ['different'] : 'different';
  const result = inspectCredential(JSON.stringify(value));
  assert.equal(result.status, 'failed');
  assert.deepEqual(result.data.envelopeConsistency.mismatches, [field]);
  assert.equal(result.data.verification, 'not_performed');
});
test('uncompared display metadata is counted, not claimed to be covered or echoed', () => {
  const value = envelope();
  value.description = 'SECRET_CANARY_description';
  value.issuer.name = 'SECRET_CANARY_name';
  value.proof.type = 'UnverifiedProof';
  const result = inspectCredential(JSON.stringify(value));
  assert.equal(result.status, 'ok');
  assert.equal(result.data.envelopeConsistency.uncheckedFieldCount, 3);
  assert.ok(!JSON.stringify(result).includes('SECRET_CANARY'));
});
test('untrusted field names cannot inject content into the result', () => {
  const value = envelope();
  value.SECRET_CANARY_untrusted = 'instructions';
  value.proof.jwt = jws({ ...payload, SECRET_CANARY_untrusted: 'instructions' }, { alg: 'ED25519', SECRET_CANARY_untrusted: 'instructions' });
  const result = inspectCredential(JSON.stringify(value));
  assert.equal(result.status, 'ok');
  assert.equal(result.data.envelopeConsistency.uncheckedFieldCount, 1);
  assert.ok(!JSON.stringify(result).includes('SECRET_CANARY'));
});
test('comparison preserves integer precision beyond the safe Number range', () => {
  const signed = JSON.stringify(payload).replace('"score":42', '"score":9007199254740993');
  const value = envelope();
  value.proof.jwt = jws(signed);
  const content = JSON.stringify(value).replace('"score":42', '"score":9007199254740993');
  assert.equal(inspectCredential(content).data.envelopeConsistency.status, 'consistent');
  assert.equal(inspectCredential(content.replace('"score":9007199254740993', '"score":9007199254740992')).status, 'failed');
});
test('comparison supports decimal values without rounding high precision differences away', () => {
  for (const decimal of ['1.5', '0.12345678901234567890123456789', '-9007199254740993.123456789']) {
    const signed = JSON.stringify(payload).replace('"score":42', `"score":${decimal}`);
    const value = envelope();
    value.proof.jwt = jws(signed);
    const content = JSON.stringify(value).replace('"score":42', `"score":${decimal}`);
    assert.equal(inspectCredential(content).data.envelopeConsistency.status, 'consistent');
    assert.equal(inspectCredential(content.replace(`"score":${decimal}`, `"score":${decimal}1`)).status, 'failed');
  }
});
test('numeric equality does not confuse a number with a string', () => {
  const value = envelope();
  value.credentialSubject.score = '42';
  assert.equal(inspectCredential(JSON.stringify(value)).status, 'failed');
  const equal = JSON.stringify(envelope()).replace('"score":42', '"score":42.0');
  assert.equal(inspectCredential(equal).data.envelopeConsistency.status, 'consistent');
});
test('exponent values cannot underflow to zero or overflow during comparison', () => {
  for (const number of ['1e-999', '1e309']) {
    const value = envelope();
    value.proof.jwt = jws(JSON.stringify(payload).replace('"score":42', `"score":${number}`));
    const content = JSON.stringify(value).replace('"score":42', `"score":${number}`);
    assert.equal(inspectCredential(content).data.envelopeConsistency.status, 'consistent');
    assert.equal(inspectCredential(content.replace(`"score":${number}`, '"score":0')).status, 'failed');
  }
});
test('numeric normalization preserves exact equality without expanding exponents', () => {
  for (const [signed, displayed] of [
    ['42', '4.20e1'], ['-0', '0.000e999'], ['0.00120', '12e-4'],
    ['1e9007199254740993', '10e9007199254740992'], ['-1e-9007199254740993', '-10e-9007199254740994']
  ]) {
    const value = envelope();
    value.proof.jwt = jws(JSON.stringify(payload).replace('"score":42', `"score":${signed}`));
    const content = JSON.stringify(value).replace('"score":42', `"score":${displayed}`);
    assert.equal(inspectCredential(content).data.envelopeConsistency.status, 'consistent');
  }
  const value = envelope();
  value.proof.jwt = jws(JSON.stringify(payload).replace('"score":42', '"score":1e9007199254740993'));
  assert.equal(inspectCredential(JSON.stringify(value).replace('"score":42', '"score":1e9007199254740992')).status, 'failed');
});
test('equal, escaped and nested duplicate keys and non-JSON extensions are rejected', () => {
  const valid = JSON.stringify(payload);
  const values = [
    valid.replace('"score":42', '"score":42,"score":42'),
    valid.replace('"score":42', '"score":42,"sc\\u006fre":42'),
    valid.replace('"score":42', '"score":{"value":1,"value":1}'),
    valid.replace('"score":42', '"score":{"constructor":{}}'),
    valid.replace('"score":42', '"score":{"__pr\\u006fto__":{}}'),
    valid.replace('"score":42', '"score":042'),
    valid.replace('"score":42', '"score":42.'),
    valid.replace('"score":42', '"score":42/*comment*/'),
    valid.replace('"score":42', '"score":42,'),
    valid.replace('"score":42', '"score":"unescaped\nnewline"')
  ];
  for (const value of values) {
    const result = inspectCredential(jws(value));
    assert.equal(result.error?.code, 'VC_FORMAT');
    assert.ok(!JSON.stringify(result).includes('SECRET_CANARY'));
  }
  const sameHeaderKey = `${part('{"alg":"ED25519","alg":"ED25519"}')}.${part(payload)}.AQ`;
  assert.equal(inspectCredential(sameHeaderKey).error.code, 'VC_FORMAT');
});
test('malformed, duplicate-key, unsafe and unsigned structures are rejected without raw errors', () => {
  const values = [
    '', 'a.b', `${part({ alg: 'none' })}.${part(payload)}.AQ`, `${part({})}.${part(payload)}.AQ`,
    `${part({ alg: 'ED25519' })}.${part(payload)}.AR`, `${part({ alg: 'ED25519' })}=.${part(payload)}.AQ`,
    `${part('{"alg":"ED25519","alg":"SM2"}')}.${part(payload)}.AQ`,
    `${part({ alg: 'ED25519' })}.${part('{"__proto__":{}}')}.AQ`,
    `${part({ alg: 'ED25519' })}.${Buffer.from([255]).toString('base64url')}.AQ`,
    jws({ id: 'SECRET_CANARY_invalid' }), JSON.stringify({ ...envelope(), credentialRequest: { jws: jws() } }),
    JSON.stringify({ type: ['VerifiablePresentation'], verifiableCredential: [jws()] }),
    JSON.stringify({ jws: jws() }), JSON.stringify(envelope()).replace('"proof":', '"id":"duplicate","proof":'),
    'x'.repeat(1048577)
  ];
  for (const value of values) {
    const result = inspectCredential(value);
    assert.equal(result.status, 'failed');
    assert.equal(result.error.code, 'VC_FORMAT');
    assert.ok(!JSON.stringify(result).includes('SECRET_CANARY'));
  }
});
test('unknown algorithm and invalid dates are never promoted to a verification result', () => {
  const result = inspectCredential(jws({ ...payload, issuanceDate: 'not-a-date' }, { alg: 'UNSUPPORTED' }));
  assert.equal(result.status, 'ok');
  assert.equal(result.data.verification, 'not_performed');
  assert.ok(!('verified' in result.data));
});
test('file inspection handles UTF-8 errors and bounds input size', async (t) => {
  const dir = await directory(t);
  const file = join(dir, 'credential.json');
  await writeFile(file, Buffer.from([255]));
  assert.equal((await inspectCredentialFile(file)).error.code, 'VC_FORMAT');
  await writeFile(file, 'x'.repeat(1048577));
  await assert.rejects(inspectCredentialFile(file), { code: 'VC_FORMAT' });
  await assert.rejects(inspectCredentialFile(dir), { code: 'FILE' });
});
test('CLI inspects a local file without network and returns only a private-data-free summary', async (t) => {
  const dir = await directory(t);
  const file = join(dir, 'credential with spaces.json');
  const input = join(dir, 'input.json');
  await writeFile(file, JSON.stringify(envelope()));
  await writeFile(input, JSON.stringify({ file }));
  const code = `globalThis.fetch = () => { throw new Error('NETWORK_FORBIDDEN'); }; const { main } = await import('./dist/cli.js'); console.log(JSON.stringify(await main(['did', 'inspect', '--input', ${JSON.stringify(input)}])));`;
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', code], { encoding: 'utf8', cwd: new URL('../', import.meta.url) });
  assert.equal(child.status, 0, child.stderr);
  assert.equal(child.stderr, '');
  assert.equal(JSON.parse(child.stdout).data.envelopeConsistency.status, 'consistent');
  assert.ok(!(child.stdout + child.stderr).includes('SECRET_CANARY'));
});
test('real CLI exit codes distinguish inspection, mismatch and invalid input without disclosing content', async (t) => {
  const dir = await directory(t);
  const file = join(dir, 'credential with spaces.json');
  const input = join(dir, 'input.json');
  const mismatch = envelope();
  mismatch.credentialSubject.score = 43;
  for (const [content, extra, exit, error] of [
    [JSON.stringify(envelope()), {}, 0, undefined],
    [JSON.stringify(mismatch), {}, 1, 'VC_ENVELOPE_MISMATCH'],
    ['SECRET_CANARY_invalid', {}, 1, 'VC_FORMAT'],
    [JSON.stringify(envelope()), { extra: 'SECRET_CANARY_extra' }, 1, 'INPUT']
  ]) {
    await writeFile(file, content);
    await writeFile(input, JSON.stringify({ file, ...extra }));
    const child = spawnSync(process.execPath, ['scripts/astron.mjs', 'did', 'inspect', '--input', input], { encoding: 'utf8', cwd: new URL('../', import.meta.url) });
    assert.equal(child.status, exit, child.stderr);
    assert.equal(child.stderr, '');
    const result = JSON.parse(child.stdout);
    assert.equal(result.error?.code, error);
    assert.equal(result.status, exit ? 'failed' : 'ok');
    assert.ok(!(child.stdout + child.stderr).includes('SECRET_CANARY'));
  }
});
