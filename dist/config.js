import { readFile } from 'node:fs/promises';
import JSONbig from 'json-bigint';
import { z } from 'zod';
import { assert, ToolError } from './core.js';
import { publicIdentity, validateAddress } from './offline.js';
// BOP SDKs omit protobuf chain_id (default 0) on both networks. This is not hello.network_id.
export const BOP_CHAIN_ID = '0';
const httpsUrl = z.string().url().refine((value) => {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password && !url.search && !url.hash;
}, 'Use HTTPS without credentials, query or fragment.');
const wsUrl = z.string().url().refine((value) => {
    const url = new URL(value);
    return url.protocol === 'wss:' && !url.username && !url.password && !url.search && !url.hash;
}, 'Use WSS without credentials, query or fragment.');
export const bopProbeSchema = z.object({
    family: z.literal('astron-international'), environment: z.literal('testnet'),
    url: httpsUrl, address: z.string().min(1)
}).strict();
export const evidenceContractSchema = z.object({
    version: z.literal('demo-20260908'), confirmed: z.boolean(),
    trial: z.literal(true).optional(), tokenHeader: z.literal('accessToken'), hash: z.literal('sha256'),
    fileNameMax: z.union([z.literal(40), z.literal(80)])
}).strict().refine((value) => value.confirmed || (value.trial === true && value.fileNameMax === 40), 'Unconfirmed profiles require explicit trial mode and the conservative 40-character filename limit.');
export const configSchema = z.object({
    network: z.object({ family: z.literal('astron-international'), name: z.string().min(1), expectedChainId: z.string().min(1).optional() }).strict(),
    bop: z.object({ url: httpsUrl, applicationUrl: httpsUrl.optional(), subscriptionUrl: wsUrl.optional() }).strict().optional(),
    evidence: z.object({
        url: httpsUrl,
        contract: evidenceContractSchema
    }).strict().optional(),
    did: z.object({ platformUrl: httpsUrl, credentialUrl: httpsUrl, revocationUrl: httpsUrl.optional(), routeMode: z.enum(['standard', 'issuer-portal']) }).strict().optional()
}).strict().refine((value) => value.bop || value.evidence || value.did, 'Configure at least one international platform: bop, evidence or did.');
const label = z.string().regex(/^[\p{L}\p{N}_-]{1,40}$/u);
const identity = z.object({ id: label, bid: z.string().min(1).optional(), publicKey: z.string().min(1).optional() });
const identitySchema = z.discriminatedUnion('role', [
    identity.extend({ role: z.enum(['developer', 'evidence']), credentialRef: label }).strict(),
    identity.extend({ role: z.enum(['holder', 'issuer', 'verifier']) }).strict()
]);
const bookSchema = z.object({ nodes: z.array(z.object({
        id: label, environment: z.enum(['mainnet', 'testnet']), config: configSchema,
        identities: z.array(identitySchema)
    }).strict()).min(1) }).strict();
const strictJson = JSONbig({ strict: true, protoAction: 'error', constructorAction: 'error' });
async function readConfig(path) {
    if (!path)
        throw new ToolError('CONFIG_REQUIRED', 'Provide --config with your confirmed international Astron deployment. There is no default node.', 'needs_input');
    try {
        return strictJson.parse(await readFile(path, 'utf8'));
    }
    catch {
        throw new ToolError('CONFIG', 'Cannot read or parse the configuration.');
    }
}
function parseBook(value) {
    const result = bookSchema.safeParse(value);
    if (!result.success) {
        const issue = result.error.issues[0];
        const field = issue.path.join('.') || 'nodes';
        const missing = issue.path.reduce((item, key) => item && typeof item === 'object' ? Reflect.get(item, key) : undefined, value) === undefined;
        throw new ToolError('CONFIG', `Check public profile field: ${field}. Use references/profiles.example.json; never add secret fields.`, missing ? 'needs_input' : 'failed');
    }
    const nodes = new Set();
    const refs = new Set();
    for (const node of result.data.nodes) {
        assert(!nodes.has(node.id), 'CONFIG', 'Duplicate node id. Use separate ids for mainnet and testnet.');
        nodes.add(node.id);
        const ids = new Set();
        for (const account of node.identities) {
            assert(!ids.has(account.id), 'CONFIG', 'Duplicate identity id within a node.');
            ids.add(account.id);
            const platform = account.role === 'developer' ? 'bop' : account.role === 'evidence' ? 'evidence' : 'did';
            assert(node.config[platform], 'CONFIG', `Identity requires config.${platform} on its own node.`);
            if ('credentialRef' in account) {
                assert(!refs.has(account.credentialRef), 'CONFIG', 'Use a distinct credentialRef for each profile identity.');
                refs.add(account.credentialRef);
            }
            if (account.publicKey) {
                const derived = publicIdentity(account.publicKey).address;
                assert(!account.bid || derived === account.bid, 'CONFIG', 'Profile bid does not match publicKey.');
                account.bid = derived;
            }
            if (account.bid)
                assert(validateAddress(account.bid), 'CONFIG', 'Invalid profile bid.');
        }
    }
    return result.data.nodes;
}
export async function listProfiles(path) {
    const nodes = parseBook(await readConfig(path));
    return { networkConnected: false, nodes: nodes.map(({ id, environment, identities }) => ({
            id, environment, identities: identities.map(({ id, role }) => ({ id, role }))
        })) };
}
export async function loadDeployment(path, nodeId, identityId) {
    const parsed = await readConfig(path);
    if (parsed && typeof parsed === 'object' && Object.hasOwn(parsed, 'nodes')) {
        const node = parseBook(parsed).find((item) => item.id === nodeId);
        if (!node)
            throw new ToolError('NODE_REQUIRED', 'Select an existing --node from config list; there is no default.', 'needs_input');
        const selected = node.identities.find((item) => item.id === identityId);
        if (identityId !== undefined && !selected)
            throw new ToolError('IDENTITY_REQUIRED', 'Select an --identity listed on this node.', 'needs_input');
        return { config: node.config, node: node.id, environment: node.environment, identity: selected };
    }
    assert(nodeId === undefined && identityId === undefined, 'CONFIG', 'Profile selectors require a nodes configuration.');
    const result = configSchema.safeParse(parsed);
    if (!result.success) {
        const issue = result.error.issues[0];
        if (!issue.path.length && issue.code === 'custom')
            throw new ToolError('CONFIG', issue.message);
        const fields = result.error.issues.map((item) => item.path.join('.') || 'configuration');
        throw new ToolError('CONFIG', `Invalid public configuration fields: ${fields.join(', ')}. No secret fields are accepted.`);
    }
    return { config: result.data };
}
export async function loadConfig(path) {
    return (await loadDeployment(path)).config;
}
