import { z } from 'zod';
import encryption from '@caict-bif/bif-encryption';
import { assert, ToolError } from './core.js';
import { publicIdentity, verifySignature } from './offline.js';
import { inspectTransaction } from './transactions.js';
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
function password(value) {
    assert(typeof value === 'string' && value.length > 0, 'KEYSTORE_PASSWORD', 'A nonempty password is required.');
}
function identity(privateKey) {
    assert(encryption.isPrivateKey(privateKey), 'KEYSTORE_KEY', 'Expected a supported Astron encoded private key.');
    const crypto = encryption.getCryptoTypeFromPrivKey(privateKey);
    assert(crypto === encryption.CRYPTO_ED25519 || crypto === encryption.CRYPTO_SM2, 'KEYSTORE_KEY', 'Only ED25519 and SM2 identities are supported.');
    return { ...publicIdentity(encryption.getEncPublicKey(privateKey)), algorithm: (crypto === encryption.CRYPTO_ED25519 ? 'ED25519' : 'SM2') };
}
function parse(value) {
    const parsed = storeSchema.safeParse(value);
    assert(parsed.success, 'KEYSTORE_FORMAT', 'Expected the supported Astron legacy Keystore shape, a 32-byte salt, 16-byte IV and bounded scrypt N=16384/32768/65536, r=8, p=1. Other formats and parameters are not enabled.');
    return parsed.data;
}
export function inspectKeystore(value, expectedPublicKey) {
    const expected = publicIdentity(expectedPublicKey);
    const store = parse(value);
    assert(store.address === undefined || store.address === expected.address, 'KEYSTORE_IDENTITY', 'Keystore address does not match the explicitly selected public identity.');
    return { ...store, address: expected.address };
}
function unlock(value, secret, expectedPublicKey) {
    const expected = publicIdentity(expectedPublicKey);
    const store = parse(value);
    assert(store.address === undefined || store.address === expected.address, 'KEYSTORE_IDENTITY', 'Keystore address does not match the explicitly selected public identity.');
    password(secret);
    let privateKey;
    try {
        privateKey = encryption.getPrivateKeyByKeystore({ ...store, address: expected.address }, secret);
        assert(identity(privateKey).publicKey === expected.publicKey, 'KEYSTORE_IDENTITY', 'Decrypted key does not match the selected public identity.');
    }
    catch {
        throw new ToolError('KEYSTORE_UNLOCK', 'Keystore could not be unlocked for the selected public identity. No key or raw dependency error was emitted.');
    }
    return privateKey;
}
// Secret-bearing functions; callers must obtain consent and avoid logging inputs.
export function importKeystore(privateKey, secret) {
    password(secret);
    try {
        const publicInfo = identity(privateKey);
        const keystore = parse(encryption.generateKeyStore(privateKey, secret));
        return { identity: publicInfo, keystore, activated: false, balanceChecked: false };
    }
    catch {
        throw new ToolError('KEYSTORE_CREATE', 'Could not create an encrypted Keystore from a supported identity.');
    }
}
export function createKeystore(algorithm, secret) {
    password(secret);
    assert(algorithm === 'ED25519' || algorithm === 'SM2', 'KEYSTORE_ALGORITHM', 'Choose ED25519 or SM2 explicitly.');
    let privateKey;
    try {
        privateKey = (algorithm === 'ED25519' ? encryption.getBidAndKeyPair() : encryption.getBidAndKeyPairBySM2()).encPrivateKey;
        return importKeystore(privateKey, secret);
    }
    catch {
        throw new ToolError('KEYSTORE_CREATE', 'Could not create a supported encrypted identity.');
    }
    finally {
        privateKey = undefined;
    }
}
export function rekeyKeystore(value, oldPassword, newPassword, expectedPublicKey) {
    password(newPassword);
    let privateKey;
    try {
        privateKey = unlock(value, oldPassword, expectedPublicKey);
        return importKeystore(privateKey, newPassword);
    }
    finally {
        privateKey = undefined;
    }
}
export function signKeystoreTransaction(value, secret, expectedPublicKey, blob, expected) {
    const checked = inspectTransaction(blob, expected);
    assert(publicIdentity(expectedPublicKey).address === checked.transaction.sourceAddress, 'KEYSTORE_IDENTITY', 'Transaction source must match the selected master-key identity.');
    let privateKey;
    try {
        privateKey = unlock(value, secret, expectedPublicKey);
        const signature = encryption.sign(checked.blob, privateKey);
        assert(verifySignature(checked.blob, signature, expectedPublicKey), 'KEYSTORE_SIGN', 'Local signing did not produce a valid signature for the inspected transaction.');
        return signature;
    }
    catch (error) {
        if (error instanceof ToolError)
            throw error;
        throw new ToolError('KEYSTORE_SIGN', 'Local transaction signing failed. No key or raw dependency error was emitted.');
    }
    finally {
        privateKey = undefined;
    }
}
export function signKeystoreDidChallenge(value, secret, expectedPublicKey, challenge) {
    assert(typeof challenge === 'string' && /^(?:[a-fA-F0-9]{2})+$/.test(challenge), 'KEYSTORE_CHALLENGE', 'DID login requires a complete hexadecimal challenge.');
    let privateKey;
    try {
        privateKey = unlock(value, secret, expectedPublicKey);
        const signature = encryption.sign(challenge, privateKey);
        assert(verifySignature(challenge, signature, expectedPublicKey), 'KEYSTORE_SIGN', 'Local DID challenge signing did not produce a valid signature.');
        return signature;
    }
    catch (error) {
        if (error instanceof ToolError)
            throw error;
        throw new ToolError('KEYSTORE_SIGN', 'Local DID challenge signing failed. No key or raw dependency error was emitted.');
    }
    finally {
        privateKey = undefined;
    }
}
// Dedicated DID write payload/blob signer; kept separate from transaction and login challenge signing.
export function signKeystoreDidPayload(value, secret, expectedPublicKey, messageHex) {
    assert(typeof messageHex === 'string' && /^(?:[a-fA-F0-9]{2})+$/.test(messageHex), 'KEYSTORE_DID_PAYLOAD', 'DID payload signing requires complete hexadecimal bytes.');
    let privateKey;
    try {
        privateKey = unlock(value, secret, expectedPublicKey);
        const signature = encryption.sign(messageHex, privateKey);
        assert(verifySignature(messageHex, signature, expectedPublicKey), 'KEYSTORE_SIGN', 'Local DID payload signing did not produce a valid signature.');
        return signature;
    }
    catch (error) {
        if (error instanceof ToolError)
            throw error;
        throw new ToolError('KEYSTORE_SIGN', 'Local DID payload signing failed. No key or raw dependency error was emitted.');
    }
    finally {
        privateKey = undefined;
    }
}
