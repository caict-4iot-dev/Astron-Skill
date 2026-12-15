import { Bop } from './bop.js';
import { type Result } from './core.js';
import { type TransactionPlan } from './transactions.js';
type Prepared = {
    version: 1;
    target: ReturnType<Bop['target']>;
    publicKey: string;
    transaction: TransactionPlan;
    blob: string;
    hash: string;
    fee: Awaited<ReturnType<Bop['estimateTransaction']>>;
};
type Signer = (blob: string) => Promise<string>;
export declare class BopTransactions {
    private readonly bop;
    constructor(bop: Bop);
    executeLocal(value: Prepared, confirm: (summary: Prepared & {
        warning: string;
    }) => Promise<boolean>, sign: Signer): Promise<Result>;
    executeKeystoreLocal(value: Prepared, password: string, confirm: (summary: Prepared & {
        warning: string;
    }) => Promise<boolean>): Promise<Result>;
    private bind;
    confirmationDigest(value: unknown): string;
    private preflight;
    prepare(value: unknown, publicKey: string): Promise<Prepared>;
    execute(value: Prepared, journalDirectory: string, confirm: (summary: Prepared & {
        warning: string;
    }) => Promise<boolean>, sign: Signer, checked?: boolean): Promise<Result>;
    private record;
    status(recordPath: string): Promise<Result>;
    statusLocal(sourceAddress: string, transactionHash: string): Promise<Result>;
    private savedStatus;
    private reconcile;
}
export {};
