import { type Config } from './config.js';
import { type Result } from './core.js';
import { Http, type Transport } from './http.js';
export type DidSigner = {
    readonly address: string;
    readonly publicKey: string;
    readonly algorithm: 'ED25519' | 'SM2';
    sign(messageHex: string): string | Promise<string>;
};
export type DidLoginReview = (plan: {
    bid: string;
    publicKey: string;
    request: unknown;
    urls: string[];
}) => boolean | Promise<boolean>;
export declare function createDidKeystoreSigner(input: {
    keystore: unknown;
    password: string;
    publicKey: string;
    address: string;
    algorithm: 'ED25519' | 'SM2';
    reviewLogin: DidLoginReview;
}): DidSigner & {
    reviewLogin: DidLoginReview;
};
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
type Page = {
    pageStart: number;
    pageSize: number;
};
type Holder = {
    getTemplate(session: Session, input: {
        templateId: string;
        lang?: string;
    }): Promise<unknown>;
    listRecommendedCredentials(session: Session, input: Page): Promise<unknown>;
    listCredentials(session: Session, input: {
        pageStart?: number;
        pageSize?: number;
        issuerBid?: string;
        status?: readonly string[];
    }): Promise<unknown>;
    listPendingApplications(session: Session, input: Page): Promise<unknown>;
    getApplicationStatus(session: Session, applyNo: string): Promise<unknown>;
    downloadCredential(session: Session, input: {
        credentialId: string;
    }): Promise<unknown>;
};
type Issuer = {
    listApplications(session: Session, input: Page & {
        status?: readonly number[];
        applyNo?: string;
        userBid?: string;
    }): Promise<unknown>;
    getApplicationDetail(session: Session, input: {
        applyNo?: string;
        credentialBid?: string;
        lang?: string;
    }): Promise<unknown>;
    listTemplates(session: Session, input: Page & {
        auditStatus?: number;
        templateName?: string;
    }): Promise<unknown>;
    listIndustries(session: Session): Promise<unknown>;
    listCategories(session: Session): Promise<unknown>;
};
export type DidSdk = {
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
            create(platform: Platform): Holder;
        };
        issuer: {
            create(platform: Platform): Issuer;
        };
    };
};
export declare const didReadPaths: {
    readonly 'holder-template': "server/credential/template/detail";
    readonly 'holder-recommended': "server/credential/recommend/list";
    readonly 'holder-credentials': "server/credential/owner/list";
    readonly 'holder-pending': "server/credential/my/pending/list";
    readonly 'holder-application-status': "server/credential/owner/list";
    readonly 'holder-download': "server/credential/download";
    readonly 'issuer-applications': "server/vc/list";
    readonly 'issuer-application-detail': "server/vc/detail";
    readonly 'issuer-templates': "server/vc/manage/template/list";
    readonly 'issuer-industries': "server/vc/industry/list";
    readonly 'issuer-categories': "server/vc/category/list";
};
export declare class DidReads {
    private readonly sdk;
    private readonly http;
    private readonly config;
    constructor(config: Config, sdk: DidSdk, http?: Http);
    query(value: unknown, signer: DidSigner & {
        reviewLogin(plan: {
            bid: string;
            publicKey: string;
            request: unknown;
            urls: string[];
        }): boolean | Promise<boolean>;
    }): Promise<Result>;
}
export {};
