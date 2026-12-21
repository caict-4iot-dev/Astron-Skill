import { z } from 'zod';
type Algorithm = 'ED25519' | 'SM2';
declare const storeSchema: z.ZodObject<{
    address: z.ZodOptional<z.ZodString>;
    aesctr_iv: z.ZodString;
    cypher_text: z.ZodString;
    scrypt_params: z.ZodObject<{
        n: z.ZodUnion<readonly [z.ZodLiteral<16384>, z.ZodLiteral<32768>, z.ZodLiteral<65536>]>;
        r: z.ZodLiteral<8>;
        p: z.ZodLiteral<1>;
        salt: z.ZodString;
    }, z.core.$strict>;
    version: z.ZodNumber;
}, z.core.$strict>;
type Store = z.infer<typeof storeSchema>;
export declare function inspectKeystore(value: unknown, expectedPublicKey: string): Store;
export declare function importKeystore(privateKey: string, secret: string): {
    identity: {
        algorithm: Algorithm;
        publicKey: string;
        address: string;
        rawPublicKey: string;
    };
    keystore: {
        aesctr_iv: string;
        cypher_text: string;
        scrypt_params: {
            n: 65536 | 16384 | 32768;
            r: 8;
            p: 1;
            salt: string;
        };
        version: number;
        address?: string | undefined;
    };
    activated: boolean;
    balanceChecked: boolean;
};
export declare function createKeystore(algorithm: Algorithm, secret: string): {
    identity: {
        algorithm: Algorithm;
        publicKey: string;
        address: string;
        rawPublicKey: string;
    };
    keystore: {
        aesctr_iv: string;
        cypher_text: string;
        scrypt_params: {
            n: 65536 | 16384 | 32768;
            r: 8;
            p: 1;
            salt: string;
        };
        version: number;
        address?: string | undefined;
    };
    activated: boolean;
    balanceChecked: boolean;
};
export declare function rekeyKeystore(value: unknown, oldPassword: string, newPassword: string, expectedPublicKey: string): {
    identity: {
        algorithm: Algorithm;
        publicKey: string;
        address: string;
        rawPublicKey: string;
    };
    keystore: {
        aesctr_iv: string;
        cypher_text: string;
        scrypt_params: {
            n: 65536 | 16384 | 32768;
            r: 8;
            p: 1;
            salt: string;
        };
        version: number;
        address?: string | undefined;
    };
    activated: boolean;
    balanceChecked: boolean;
};
export declare function signKeystoreTransaction(value: unknown, secret: string, expectedPublicKey: string, blob: unknown, expected: unknown): string;
export declare function signKeystoreDidChallenge(value: unknown, secret: string, expectedPublicKey: string, challenge: string): string;
export declare function signKeystoreDidPayload(value: unknown, secret: string, expectedPublicKey: string, messageHex: string): string;
export {};
