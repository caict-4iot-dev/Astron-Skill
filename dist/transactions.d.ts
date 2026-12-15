import { z } from 'zod';
declare const transactionSchema: z.ZodObject<{
    sourceAddress: z.ZodString;
    nonce: z.ZodPipe<z.ZodString, z.ZodString>;
    feeLimitUnits: z.ZodPipe<z.ZodString, z.ZodString>;
    gasPriceUnits: z.ZodPipe<z.ZodString, z.ZodString>;
    ceilLedgerSeq: z.ZodPipe<z.ZodString, z.ZodString>;
    chainId: z.ZodPipe<z.ZodString, z.ZodString>;
    domainId: z.ZodPipe<z.ZodPipe<z.ZodString, z.ZodString>, z.ZodString>;
    operations: z.ZodArray<z.ZodDiscriminatedUnion<[z.ZodObject<{
        kind: z.ZodLiteral<"transfer">;
        destAddress: z.ZodString;
        amountUnits: z.ZodPipe<z.ZodString, z.ZodString>;
    }, z.core.$strict>, z.ZodObject<{
        kind: z.ZodLiteral<"contract-call">;
        destAddress: z.ZodString;
        amountUnits: z.ZodPipe<z.ZodString, z.ZodString>;
        input: z.ZodString;
    }, z.core.$strict>, z.ZodObject<{
        kind: z.ZodLiteral<"account-activate">;
        destAddress: z.ZodString;
        initBalanceUnits: z.ZodPipe<z.ZodString, z.ZodString>;
    }, z.core.$strict>, z.ZodObject<{
        kind: z.ZodLiteral<"contract-deploy">;
        contractType: z.ZodEnum<{
            javascript: "javascript";
            evm: "evm";
        }>;
        payload: z.ZodString;
        initBalanceUnits: z.ZodPipe<z.ZodString, z.ZodString>;
        initInput: z.ZodString;
    }, z.core.$strict>, z.ZodObject<{
        kind: z.ZodLiteral<"set-metadata">;
        key: z.ZodString;
        value: z.ZodString;
        version: z.ZodPipe<z.ZodString, z.ZodString>;
        deleteFlag: z.ZodBoolean;
    }, z.core.$strict>], "kind">>;
}, z.core.$strict>;
export type TransactionPlan = z.infer<typeof transactionSchema>;
export declare function buildTransaction(value: unknown): {
    transaction: TransactionPlan;
    blob: string;
    bytes: number;
    signed: false;
    networkChecked: false;
};
export declare function feeProjection(value: unknown): Record<string, unknown>;
export declare function inspectTransaction(blob: unknown, expected: unknown): ReturnType<typeof buildTransaction>;
export {};
