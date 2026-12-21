import { z } from 'zod';
export declare const BOP_CHAIN_ID = "0";
export declare const bopProbeSchema: z.ZodObject<{
    family: z.ZodLiteral<"astron-international">;
    environment: z.ZodLiteral<"testnet">;
    url: z.ZodString;
    address: z.ZodString;
}, z.core.$strict>;
export declare const evidenceContractSchema: z.ZodObject<{
    version: z.ZodLiteral<"demo-20260908">;
    confirmed: z.ZodBoolean;
    trial: z.ZodOptional<z.ZodLiteral<true>>;
    tokenHeader: z.ZodLiteral<"accessToken">;
    hash: z.ZodLiteral<"sha256">;
    fileNameMax: z.ZodUnion<readonly [z.ZodLiteral<40>, z.ZodLiteral<80>]>;
}, z.core.$strict>;
export declare const configSchema: z.ZodObject<{
    network: z.ZodObject<{
        family: z.ZodLiteral<"astron-international">;
        name: z.ZodString;
        expectedChainId: z.ZodOptional<z.ZodString>;
    }, z.core.$strict>;
    bop: z.ZodOptional<z.ZodObject<{
        url: z.ZodString;
        applicationUrl: z.ZodOptional<z.ZodString>;
        subscriptionUrl: z.ZodOptional<z.ZodString>;
    }, z.core.$strict>>;
    evidence: z.ZodOptional<z.ZodObject<{
        url: z.ZodString;
        contract: z.ZodObject<{
            version: z.ZodLiteral<"demo-20260908">;
            confirmed: z.ZodBoolean;
            trial: z.ZodOptional<z.ZodLiteral<true>>;
            tokenHeader: z.ZodLiteral<"accessToken">;
            hash: z.ZodLiteral<"sha256">;
            fileNameMax: z.ZodUnion<readonly [z.ZodLiteral<40>, z.ZodLiteral<80>]>;
        }, z.core.$strict>;
    }, z.core.$strict>>;
    did: z.ZodOptional<z.ZodObject<{
        platformUrl: z.ZodString;
        credentialUrl: z.ZodString;
        revocationUrl: z.ZodOptional<z.ZodString>;
        routeMode: z.ZodEnum<{
            standard: "standard";
            "issuer-portal": "issuer-portal";
        }>;
    }, z.core.$strict>>;
}, z.core.$strict>;
export type Config = z.infer<typeof configSchema>;
declare const identitySchema: z.ZodDiscriminatedUnion<[z.ZodObject<{
    id: z.ZodString;
    bid: z.ZodOptional<z.ZodString>;
    publicKey: z.ZodOptional<z.ZodString>;
    role: z.ZodEnum<{
        evidence: "evidence";
        developer: "developer";
    }>;
    credentialRef: z.ZodString;
}, z.core.$strict>, z.ZodObject<{
    id: z.ZodString;
    bid: z.ZodOptional<z.ZodString>;
    publicKey: z.ZodOptional<z.ZodString>;
    role: z.ZodEnum<{
        holder: "holder";
        issuer: "issuer";
        verifier: "verifier";
    }>;
}, z.core.$strict>], "role">;
export type Identity = z.infer<typeof identitySchema>;
export type Deployment = {
    config: Config;
    node?: string;
    environment?: string;
    identity?: Identity;
};
export declare function listProfiles(path?: string): Promise<{
    networkConnected: boolean;
    nodes: {
        id: string;
        environment: "testnet" | "mainnet";
        identities: {
            id: string;
            role: "evidence" | "developer" | "holder" | "issuer" | "verifier";
        }[];
    }[];
}>;
export declare function loadDeployment(path?: string, nodeId?: string, identityId?: string): Promise<Deployment>;
export declare function loadConfig(path?: string): Promise<Config>;
export {};
