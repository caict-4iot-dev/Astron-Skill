import { type Result } from './core.js';
export declare function inspectCredential(content: string): Result;
export declare function checkCredentialSignature(content: string, publicKey: string): Result;
export declare function inspectCredentialFile(path: string): Promise<Result>;
export declare function checkCredentialSignatureFile(path: string, publicKey: string): Promise<Result>;
