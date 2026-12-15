export declare function encodeAbi(typeInput: unknown, values: unknown): {
    types: string[];
    data: string;
};
export declare function decodeAbi(typeInput: unknown, data: unknown): {
    types: string[];
    values: unknown[];
    addressFormat: string;
};
export declare function decodeEvent(name: string, typeInput: unknown, indexed: unknown, topics: unknown, data: unknown): {
    signature: string;
    values: unknown[];
};
export declare function abiIds(name: string, typeInput: unknown): {
    signature: string;
    selector: string;
    topic: string;
};
