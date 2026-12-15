import { type Result } from './core.js';
import { type Config } from './config.js';
import { Http } from './http.js';
export declare function jsDeploymentAddress(value: unknown): string | undefined;
export declare const readRoutes: {
    readonly hello: {
        readonly path: "hello";
        readonly fields: readonly [];
    };
    readonly getAccount: {
        readonly path: "getAccount";
        readonly fields: readonly ["address", "domainid", "height", "key"];
    };
    readonly getAccountBase: {
        readonly path: "getAccountBase";
        readonly fields: readonly ["address", "domainid"];
    };
    readonly getAccountMetaData: {
        readonly path: "getAccountMetaData";
        readonly fields: readonly ["address", "key", "domainid"];
    };
    readonly getLedger: {
        readonly path: "getLedger";
        readonly fields: readonly ["seq", "domainid", "with_validator", "with_leader"];
    };
    readonly getTransactionHistory: {
        readonly path: "getTransactionHistory";
        readonly fields: readonly ["hash", "domainid", "ledger_seq", "start", "limit"];
    };
    readonly query: {
        readonly path: "query";
        readonly fields: readonly ["bid", "hash", "tx_id", "start_time", "end_time", "tx_type", "page", "page_size", "ledger_seq"];
    };
    readonly getTransactionCache: {
        readonly path: "getTransactionCache";
        readonly fields: readonly ["pool_type", "domainid", "limit", "hash", "address"];
    };
    readonly discarded: {
        readonly path: "query/discard";
        readonly fields: readonly ["hash", "page", "page_size"];
    };
    readonly getTxCacheSize: {
        readonly path: "getTxCacheSize";
        readonly fields: readonly [];
    };
    readonly permitStatus: {
        readonly path: "data/query/status";
        readonly fields: readonly ["requestNo"];
        readonly group: "permit";
        readonly post: true;
    };
    readonly permitDetail: {
        readonly path: "data/query/detail";
        readonly fields: readonly ["requestNo"];
        readonly group: "permit";
        readonly post: true;
    };
    readonly enhancedResult: {
        readonly path: "tx/queryByTxId";
        readonly fields: readonly ["tx_id"];
        readonly group: "enhance";
    };
    readonly contractAddress: {
        readonly path: "tx/query/contractAddress";
        readonly fields: readonly ["hash"];
        readonly group: "enhance";
    };
};
export type BopCredentials = {
    apiKey: string;
    apiSecret?: string;
};
declare class BopReads {
    private readonly gateway;
    protected readonly http: Http;
    private readonly credentials;
    constructor(gateway: NonNullable<Config['bop']>, credentials: BopCredentials, http?: Http);
    protected url(group: string, path: string): URL;
    protected headers(): Record<string, string>;
    read(name: keyof typeof readRoutes, params?: Record<string, unknown>): Promise<unknown>;
    hello(params?: Record<string, unknown>): Promise<{
        response: Record<string, unknown>;
        info: Record<string, unknown>;
    }>;
    latestLedgerSeq(domainId?: string): Promise<bigint>;
    account(address: string, domainId?: string): Promise<{
        account: Record<string, unknown>;
        action?: string | undefined;
        applicationUrl?: string | undefined;
        address: string;
        balanceUnits: string;
        balance: string;
        hasXinghuo: boolean;
        nextNonce: string;
    }>;
}
export declare function probeBopTestnet(value: unknown, credentials: BopCredentials): Promise<Result>;
export declare class Bop extends BopReads {
    private readonly config;
    constructor(config: Config, credentials: BopCredentials, http?: Http);
    target(): {
        network: string;
        chainId: string;
        endpoint: string;
    };
    hello(params?: Record<string, unknown>): Promise<{
        response: Record<string, unknown>;
        info: Record<string, unknown>;
    }>;
    checkNetwork(): Promise<Record<string, unknown>>;
    estimateTransaction(value: unknown): Promise<{
        actualFeeUnits: string;
        gasUnits: string;
        scope: "documented-projection-not-complete-blob";
    }>;
    submitTransaction(blob: string, expected: unknown, publicKey: string, signature: string): Promise<Result>;
    private confirmedOperation;
    contractReceipt(params: Record<string, unknown>): Promise<{
        evmAddress?: string | undefined;
        contractAddress: string;
        hash: string;
        ledgerSeq: string;
    } | {
        signature: string;
        values: unknown[];
        hash: string;
        ledgerSeq: string;
        contractAddress: string;
        childHash: string;
    }>;
    callContract(params: Record<string, unknown>): Promise<unknown>;
}
export {};
