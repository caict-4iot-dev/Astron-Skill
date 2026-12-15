export type Transport = typeof fetch;
export declare class Http {
    private readonly fetcher;
    private readonly timeoutMs;
    constructor(fetcher?: Transport, timeoutMs?: number);
    request(url: URL, method: 'GET' | 'POST', body?: unknown, headers?: Record<string, string>, write?: boolean): Promise<Response>;
    data(url: URL, method: 'GET' | 'POST', body?: unknown, headers?: Record<string, string>, write?: boolean): Promise<unknown>;
}
export declare function endpoint(base: string, path: string): URL;
