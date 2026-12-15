type SourceIndex = {
    scope: string;
    sources: {
        id: string;
        files: string[];
    }[];
};
export declare function sources(): Promise<SourceIndex>;
export declare function search(query: string): Promise<unknown[]>;
export {};
