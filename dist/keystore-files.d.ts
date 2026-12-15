export declare function localStateDirectory(): string;
export declare function localRecordDirectory(kind: 'bop' | 'evidence'): Promise<string>;
export declare function checkLocalRecord(path: string): Promise<void>;
export declare function localBopAccountDirectory(account: string): Promise<string>;
export declare class KeystoreFiles {
    readonly directory: string;
    private path;
    private directories;
    save(value: unknown, expectedPublicKey: string): Promise<{
        file: string;
        identityVerified: false;
    }>;
    load(expectedPublicKey: string): Promise<{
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
        identityVerified: false;
    }>;
    rekey(expectedPublicKey: string, oldPassword: string, newPassword: string): Promise<{
        file: string;
        identityVerified: true;
    }>;
}
