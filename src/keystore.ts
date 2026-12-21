import { z } from 'zod';
import encryption from '@caict-bif/bif-encryption';
import { assert, ToolError } from './core.js';
import { publicIdentity, verifySignature } from './offline.js';
import { inspectTransaction } from './transactions.js';

type Algorithm = 'ED25519' | 'SM2';
const storeSchema = z.object({
  address: z.string().optional(),
  aesctr_iv: z.string().regex(/^[a-fA-F0-9]{32}$/),
  cypher_text: z.string().regex(/^(?:[a-fA-F0-9]{2}){1,256}$/),
  scrypt_params: z.object({
    n: z.union([z.literal(16384), z.literal(32768), z.literal(65536)]),
    r: z.literal(8), p: z.literal(1),
    salt: z.string().regex(/^[a-fA-F0-9]{64}$/)
  }).strict(),
  version: z.number().int().safe().positive()
}).strict();
type Store = z.infer<typeof storeSchema>;

function password(value: string): void {
  assert(typeof value === 'string' && value.length > 0, 'KEYSTORE_PASSWORD', 'A nonempty password is required.');
}

function identity(privateKey: string) {
  assert(encryption.isPrivateKey(privateKey), 'KEYSTORE_KEY', 'Expected a supported Astron encoded private key.');
  const crypto = encryption.getCryptoTypeFromPrivKey(privateKey);
  assert(crypto === encryption.CRYPTO_ED25519 || crypto === encryption.CRYPTO_SM2, 'KEYSTORE_KEY', 'Only ED25519 and SM2 identities are supported.');
  return { ...publicIdentity(encryption.getEncPublicKey(privateKey)), algorithm: (crypto === encryption.CRYPTO_ED25519 ? 'ED25519' : 'SM2') as Algorithm };
}

function parse(value: unknown): Store {
  const parsed = storeSchema.safeParse(value);
  assert(parsed.success, 'KEYSTORE_FORMAT', 'Expected the supported Astron legacy Keystore shape, a 32-byte salt, 16-byte IV and bounded scrypt N=16384/32768/65536, r=8, p=1. Other formats and parameters are not enabled.');
  return parsed.data;
}

export function inspectKeystore(value: unknown, expectedPublicKey: string): Store {
  const expected = publicIdentity(expectedPublicKey);
  const store = parse(value);
  assert(store.address === undefined || store.address === expected.address, 'KEYSTORE_IDENTITY', 'Keystore address does not match the explicitly selected public identity.');
  return { ...store, address: expected.address };
}

function unlock(value: unknown, secret: string, expectedPublicKey: string): string {
  const expected = publicIdentity(expectedPublicKey);
  const store = parse(value);
  assert(store.address === undefined || store.address === expected.address, 'KEYSTORE_IDENTITY', 'Keystore address does not match the explicitly selected public identity.');
  password(secret);
  let privateKey: string;
  try {
    privateKey = encryption.getPrivateKeyByKeystore({ ...store, address: expected.address }, secret);
    assert(identity(privateKey).publicKey === expected.publicKey, 'KEYSTORE_IDENTITY', 'Decrypted key does not match the selected public identity.');
  } catch { throw new ToolError('KEYSTORE_UNLOCK', 'Keystore could not be unlocked for the selected public identity. No key or raw dependency error was emitted.'); }
  return privateKey;
}

// Secret-bearing functions; callers must obtain consent and avoid logging inputs.
export function importKeystore(privateKey: string, secret: string) {
  password(secret);
  try {
    const publicInfo = identity(privateKey);
    const keystore = parse(encryption.generateKeyStore(privateKey, secret));
    return { identity: publicInfo, keystore, activated: false, balanceChecked: false };
  } catch { throw new ToolError('KEYSTORE_CREATE', 'Could not create an encrypted Keystore from a supported identity.'); }
}

export function createKeystore(algorithm: Algorithm, secret: string) {
  password(secret);
  assert(algorithm === 'ED25519' || algorithm === 'SM2', 'KEYSTORE_ALGORITHM', 'Choose ED25519 or SM2 explicitly.');
  let privateKey: string | undefined;
  try {
    privateKey = (algorithm === 'ED25519' ? encryption.getBidAndKeyPair() : encryption.getBidAndKeyPairBySM2()).encPrivateKey;
    return importKeystore(privateKey, secret);
  } catch { throw new ToolError('KEYSTORE_CREATE', 'Could not create a supported encrypted identity.'); }
  finally { privateKey = undefined; }
}

export function rekeyKeystore(value: unknown, oldPassword: string, newPassword: string, expectedPublicKey: string) {
  password(newPassword);
  let privateKey: string | undefined;
  try {
    privateKey = unlock(value, oldPassword, expectedPublicKey);
    return importKeystore(privateKey, newPassword);
  } finally { privateKey = undefined; }
}

export function signKeystoreTransaction(value: unknown, secret: string, expectedPublicKey: string, blob: unknown, expected: unknown): string {
  const checked = inspectTransaction(blob, expected);
  assert(publicIdentity(expectedPublicKey).address === checked.transaction.sourceAddress, 'KEYSTORE_IDENTITY', 'Transaction source must match the selected master-key identity.');
  let privateKey: string | undefined;
  try {
    privateKey = unlock(value, secret, expectedPublicKey);
    const signature = encryption.sign(checked.blob, privateKey);
    assert(verifySignature(checked.blob, signature, expectedPublicKey), 'KEYSTORE_SIGN', 'Local signing did not produce a valid signature for the inspected transaction.');
    return signature;
  } catch (error) {
    if (error instanceof ToolError) throw error;
    throw new ToolError('KEYSTORE_SIGN', 'Local transaction signing failed. No key or raw dependency error was emitted.');
  } finally { privateKey = undefined; }
}

export function signKeystoreDidChallenge(value: unknown, secret: string, expectedPublicKey: string, challenge: string): string {
  assert(typeof challenge === 'string' && /^(?:[a-fA-F0-9]{2})+$/.test(challenge), 'KEYSTORE_CHALLENGE', 'DID login requires a complete hexadecimal challenge.');
  let privateKey: string | undefined;
  try {
    privateKey = unlock(value, secret, expectedPublicKey);
    const signature = encryption.sign(challenge, privateKey);
    assert(verifySignature(challenge, signature, expectedPublicKey), 'KEYSTORE_SIGN', 'Local DID challenge signing did not produce a valid signature.');
    return signature;
  } catch (error) {
    if (error instanceof ToolError) throw error;
    throw new ToolError('KEYSTORE_SIGN', 'Local DID challenge signing failed. No key or raw dependency error was emitted.');
  } finally { privateKey = undefined; }
}

// Dedicated DID write payload/blob signer; kept separate from transaction and login challenge signing.
export function signKeystoreDidPayload(value: unknown, secret: string, expectedPublicKey: string, messageHex: string): string {
  assert(typeof messageHex === 'string' && /^(?:[a-fA-F0-9]{2})+$/.test(messageHex), 'KEYSTORE_DID_PAYLOAD', 'DID payload signing requires complete hexadecimal bytes.');
  let privateKey: string | undefined;
  try {
    privateKey = unlock(value, secret, expectedPublicKey);
    const signature = encryption.sign(messageHex, privateKey);
    assert(verifySignature(messageHex, signature, expectedPublicKey), 'KEYSTORE_SIGN', 'Local DID payload signing did not produce a valid signature.');
    return signature;
  } catch (error) {
    if (error instanceof ToolError) throw error;
    throw new ToolError('KEYSTORE_SIGN', 'Local DID payload signing failed. No key or raw dependency error was emitted.');
  } finally { privateKey = undefined; }
}
