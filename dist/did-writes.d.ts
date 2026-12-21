import { z } from 'zod';
import { type Config } from './config.js';
import { type Result } from './core.js';
import { type DidLoginReview, type DidSigner } from './did.js';
import { Http, type Transport } from './http.js';
export type DidWriteConfirmation = {
    operationId: string;
    action: DidWriteAction['action'];
    bid: string;
    publicKey: string;
    urls: string[];
    business: Record<string, unknown>;
    signing?: {
        blobId?: string;
        payloadId?: string;
        txHash?: string;
        digests: Record<string, string>;
        jwsClaims?: Record<string, unknown>;
    };
};
export type DidWriteSigner = {
    readonly address: string;
    readonly publicKey: string;
    readonly algorithm: 'ED25519' | 'SM2';
    signLoginChallenge(challengeHex: string): string | Promise<string>;
    signWritePayload(messageHex: string): string | Promise<string>;
    reviewLogin: DidLoginReview;
    confirmSubmit(summary: DidWriteConfirmation): boolean | Promise<boolean>;
};
export declare function createDidWriteKeystoreSigner(input: {
    keystore: unknown;
    password: string;
    publicKey: string;
    address: string;
    algorithm: 'ED25519' | 'SM2';
    reviewLogin: DidLoginReview;
    confirmSubmit: (summary: DidWriteConfirmation) => boolean | Promise<boolean>;
}): DidWriteSigner;
type Session = {
    readonly bid: string;
    readonly publicKey: string;
    readonly accessToken: string;
};
type Platform = {
    login(input: {
        bid: string;
        signer: DidSigner;
    }): Promise<Session>;
    loginAsIssuerPortal(input: {
        bid: string;
        signer: DidSigner;
    }): Promise<Session>;
};
type HolderWrite = {
    assertApplication(session: Session, input: {
        templateId: string;
        hold?: number;
    }): Promise<void>;
    applyCredential(session: Session, input: {
        templateId: string;
        rawContent?: string;
        subject?: Record<string, unknown>;
        hold?: number;
    }): Promise<string>;
};
type IssuerWrite = {
    createTemplate(session: Session, input: {
        issuer: {
            bid: string;
            signer: DidSigner;
        };
        name: string;
        industryId: string;
        categoryId: string;
        version: string;
        data: string;
        userType: string | number;
        remark?: string;
    }): Promise<{
        templateBid: string;
    }>;
    issue(session: Session, input: {
        issuer: {
            bid: string;
            signer: DidSigner;
        };
        applyNo: string;
        status: number;
        isSel?: number;
        reason?: string;
        auditContent?: string;
    }): Promise<{
        payloadId: string;
        credentialId?: string;
        payload: string;
        bcTxBlob: string;
        submitResult: Record<string, unknown>;
    }>;
    reject(session: Session, input: {
        issuer: {
            bid: string;
            signer: DidSigner;
        };
        applyNo: string;
        reason?: string;
    }): Promise<void>;
    revoke(session: Session, input: {
        issuer: {
            bid: string;
            signer: DidSigner;
        };
        credentialBid: string;
        auditNodeAddress?: string;
        remark?: string;
    }): Promise<void>;
};
export type DidWriteSdk = {
    configureBidSdk(urls: {
        vcPlatformUrl: string;
        vcCredentialUrl: string;
        vcRevocationUrl?: string;
    }): unknown;
    createVcOperations(): {
        platform: {
            create(options: {
                fetcher: Transport;
                timeoutMs: number;
                shouldRetryOn(code: number): boolean;
                routes?: Readonly<Record<string, string>>;
            }): Platform;
        };
        holder: {
            create(platform: Platform): HolderWrite;
        };
        issuer: {
            create(platform: Platform): IssuerWrite;
        };
    };
};
declare const writeActions: z.ZodDiscriminatedUnion<[z.ZodObject<{
    action: z.ZodLiteral<"holder-apply">;
    operationId: z.ZodOptional<z.ZodString>;
    templateId: z.ZodString;
    rawContent: z.ZodOptional<z.ZodString>;
    subject: z.ZodOptional<z.ZodRecord<z.ZodString, z.ZodUnknown>>;
    hold: z.ZodOptional<z.ZodNumber>;
    assertFirst: z.ZodOptional<z.ZodBoolean>;
}, z.core.$strict>, z.ZodObject<{
    action: z.ZodLiteral<"issuer-create-template">;
    operationId: z.ZodOptional<z.ZodString>;
    name: z.ZodString;
    industryId: z.ZodString;
    categoryId: z.ZodString;
    version: z.ZodString;
    data: z.ZodString;
    userType: z.ZodUnion<readonly [z.ZodString, z.ZodNumber]>;
    remark: z.ZodOptional<z.ZodString>;
}, z.core.$strict>, z.ZodObject<{
    action: z.ZodLiteral<"issuer-issue">;
    operationId: z.ZodOptional<z.ZodString>;
    applyNo: z.ZodString;
    status: z.ZodLiteral<2>;
    isSel: z.ZodOptional<z.ZodUnion<readonly [z.ZodLiteral<0>, z.ZodLiteral<1>]>>;
    reason: z.ZodOptional<z.ZodString>;
    auditContent: z.ZodOptional<z.ZodString>;
    expectedHolderBid: z.ZodOptional<z.ZodString>;
    expectedTemplateId: z.ZodOptional<z.ZodString>;
}, z.core.$strict>, z.ZodObject<{
    action: z.ZodLiteral<"issuer-reject">;
    operationId: z.ZodOptional<z.ZodString>;
    applyNo: z.ZodString;
    reason: z.ZodOptional<z.ZodString>;
}, z.core.$strict>, z.ZodObject<{
    action: z.ZodLiteral<"issuer-revoke">;
    operationId: z.ZodOptional<z.ZodString>;
    credentialBid: z.ZodString;
    auditNodeAddress: z.ZodOptional<z.ZodString>;
    remark: z.ZodOptional<z.ZodString>;
}, z.core.$strict>], "action">;
export type DidWriteAction = z.infer<typeof writeActions>;
export declare function parseDidWriteAction(value: unknown): DidWriteAction;
export declare const didWritePaths: {
    readonly assert: "server/credential/assert";
    readonly apply: "server/credential/apply";
    readonly templateCreateBlob: "server/vc/create/template/blob";
    readonly templateCreateSubmit: "server/vc/create/template/submit";
    readonly issueBlob: "server/vc/issue/audit/blob";
    readonly issueSubmit: "server/vc/issue/audit/submit";
    readonly issueDisApprove: "server/vc/audit/disApprove";
    readonly revocationBlob: "server/vc/revocation/blob";
    readonly revocationSubmit: "server/vc/revocation/submit";
};
declare const recordSchema: z.ZodObject<{
    version: z.ZodLiteral<1>;
    operationId: z.ZodString;
    action: z.ZodEnum<{
        "holder-apply": "holder-apply";
        "issuer-create-template": "issuer-create-template";
        "issuer-issue": "issuer-issue";
        "issuer-reject": "issuer-reject";
        "issuer-revoke": "issuer-revoke";
    }>;
    status: z.ZodEnum<{
        pending: "pending";
        indeterminate: "indeterminate";
        submitted: "submitted";
        submitted_unverified: "submitted_unverified";
    }>;
    bid: z.ZodString;
    publicKey: z.ZodString;
    routeMode: z.ZodEnum<{
        standard: "standard";
        "issuer-portal": "issuer-portal";
    }>;
    urls: z.ZodArray<z.ZodString>;
    business: z.ZodRecord<z.ZodString, z.ZodUnknown>;
    blobId: z.ZodOptional<z.ZodString>;
    payloadId: z.ZodOptional<z.ZodString>;
    txHash: z.ZodOptional<z.ZodString>;
    signingDigests: z.ZodOptional<z.ZodRecord<z.ZodString, z.ZodString>>;
    remoteIdentifiers: z.ZodOptional<z.ZodRecord<z.ZodString, z.ZodString>>;
    createdAt: z.ZodString;
    updatedAt: z.ZodString;
}, z.core.$strict>;
export type DidWriteRecord = z.infer<typeof recordSchema>;
export declare function readDidWriteRecord(operationId: string, directory?: string): Promise<DidWriteRecord>;
export declare class DidWrites {
    private readonly sdk;
    private readonly http;
    private readonly config;
    constructor(config: Config, sdk: DidWriteSdk, http?: Http);
    execute(value: unknown, signer: DidWriteSigner, options?: {
        recordDirectory?: string;
    }): Promise<Result>;
}
export {};
