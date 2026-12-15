export declare function hashFile(path: string): Promise<{
    algorithm: string;
    hash: string;
    bytes: string;
}>;
export declare function publicIdentity(publicKey: string): {
    publicKey: string;
    address: string;
    rawPublicKey: string;
};
export declare function validateAddress(address: string): boolean;
export declare function verifySignature(messageHex: string, signature: string, publicKey: string): boolean;
export declare function encoding(value: string, from: string, to: string): string;
