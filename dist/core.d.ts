export declare const json: {
    parse: (text: string, reviver?: (this: any, key: string, value: any) => any) => any;
    stringify: {
        (value: any, replacer?: (this: any, key: string, value: any) => any, space?: string | number): string;
        (value: any, replacer?: (number | string)[] | null, space?: string | number): string;
    };
};
export type Status = 'ok' | 'needs_input' | 'needs_confirmation' | 'pending' | 'indeterminate' | 'failed' | 'cancelled';
export type Result = {
    status: Status;
    data?: unknown;
    warnings?: string[];
    nextAction?: string;
    operationId?: string;
    error?: {
        code: string;
        message: string;
    };
};
export declare class ToolError extends Error {
    readonly code: string;
    readonly status: Status;
    constructor(code: string, message: string, status?: Status);
}
export declare function assert(condition: unknown, code: string, message: string): asserts condition;
export declare function object(value: unknown): Record<string, unknown>;
export declare function text(value: unknown, name: string): string;
export declare function uint(value: unknown, name?: string): bigint;
export declare function units(value: string): bigint;
export declare function displayUnits(value: unknown): string;
export declare function stringify(value: unknown): string;
export declare function failure(error: unknown): Result;
