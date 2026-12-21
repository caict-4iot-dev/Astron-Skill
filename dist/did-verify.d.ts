import { type Result } from './core.js';
import { type Transport } from './http.js';
import type { Bop } from './bop.js';
export declare const BID_CONTRACT_ADDRESSES: {
    readonly DDO: "did:bid:efosSF8ce2ifUDvuQj8hkZoG9iRuKuDM";
    readonly TDS: "did:bid:ef3bXwGBcqmJyw314ZWh5jadKq7X48nf";
    readonly IAM: "did:bid:efrc9NbRXt3LWSVBDQqgAGK21McegNM2";
};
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
    contracts?: {
        iam?: string;
        tds?: string;
    };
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
export declare function extractAuthorizedIssuerKeys(issuerBid: string, document: IssuerDidDocument): string[];
export declare function verifyDidCredential(input: VerifyDidCredentialInput): Promise<Result>;
export declare function verifyHolderPresentation(input: HolderPresentationInput): Promise<Result>;
export declare function verifySelectiveDisclosureCredential(input: SelectiveDisclosureInput): Result;
export declare function createBopIssuerDocumentReader(bop: Pick<Bop, 'callContract'>, contractAddress?: string): IssuerDocumentReader;
export declare function createBopChainMetadataReader(bop: Pick<Bop, 'read'>): ChainMetadataReader;
