import { readFile, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { parseArgs } from 'node:util';
import { z } from 'zod';
import { BOP_CHAIN_ID, listProfiles, loadDeployment } from './config.js';
import { assert, displayUnits, failure, json, object, stringify, text, ToolError, units } from './core.js';
import { checkJavaScript, compileSolidity } from './contracts.js';
import { Evidence, localOperationStatus, operationStatus, planDigest, prepareEvidence } from './evidence.js';
import { redactSecrets as redact } from './redact.js';
import { search, sources } from './knowledge.js';
import { encoding, hashFile, publicIdentity, validateAddress, verifySignature } from './offline.js';
import { Bop, probeBopTestnet, readRoutes } from './bop.js';
import { BopTransactions } from './bop-transactions.js';
import { BopSubscriptions } from './subscriptions.js';
import { abiIds, decodeAbi, decodeEvent, encodeAbi } from './abi.js';
import { buildTransaction, inspectTransaction } from './transactions.js';
import { didReadPaths } from './did.js';
import { checkCredentialSignatureFile, inspectCredentialFile } from './credential.js';
import { createKeystore, importKeystore } from './keystore.js';
import { KeystoreFiles } from './keystore-files.js';
const help = {
    version: '0.1.0',
    input: 'JSON via --input FILE, or --input - for stdin. Secrets are rejected by default. Selected BOP/evidence commands and Keystore create/import/rekey require explicit --allow-agent-secrets consent; model-visible input is not a secret-isolated channel.',
    commands: {
        knowledge: ['search {query}', 'sources'],
        offline: ['hash {file}', 'amount {amount} OR {units}', 'encoding {value,from,to}', 'public-key {publicKey}', 'address {address}', 'verify {messageHex,signature,publicKey}', 'abi-encode {types,values}', 'abi-decode {types,data}', 'abi-ids {name,types}', 'abi-call {name,types,values}', 'abi-event {name,types,indexed,topics,data}', 'tx-build {sourceAddress,nonce,feeLimitUnits,gasPriceUnits,ceilLedgerSeq,domainId,operations}', 'tx-inspect {blob,expected}'],
        bop: ['routes', 'contract-check {source}', 'contract-compile {language,sources,settings}', 'watch {requests,durationMs,maxEvents} --config FILE (bounded WSS sample, no credentials)', 'probe {family:"astron-international",environment:"testnet",url,address,credentials} --allow-agent-secrets (read-only observation, no saved configuration)', 'read {credentials,route,params?} --config FILE --allow-agent-secrets', 'account {credentials,address,domainId?} --config FILE --allow-agent-secrets', 'contract-call {credentials,params} --config FILE --allow-agent-secrets', 'contract-receipt {credentials,params:{hash,contractAddress?,event?}} --config FILE --allow-agent-secrets', 'prepare {credentials,publicKey,transaction} --config FILE --allow-agent-secrets [--output NEW_PLAN_FILE]', 'execute {credentials,planFile,password,confirmation:{confirmed:true,planDigest}} --config FILE --allow-agent-secrets', 'local-status {credentials,sourceAddress,hash} --config FILE --allow-agent-secrets'],
        evidence: ['hash {file}', 'prepare {file,address,fileName?} --config FILE --output NEW_FILE', 'execute {credentials,planFile,file,confirmation:{confirmed:true,planDigest}} --config FILE --allow-agent-secrets', 'read {credentials,route,params?} --config FILE --allow-agent-secrets (routes: status,local-status,info,lookup,balance,list,verify,certificate)'],
        did: ['status', 'inspect {file}', 'signature {file,publicKey}'],
        keystore: ['create {algorithm,password} --allow-agent-secrets', 'import {privateKey,password} --allow-agent-secrets', 'inspect {publicKey}', 'rekey {publicKey,oldPassword,newPassword} --allow-agent-secrets'],
        config: ['list --config PROFILES', 'check --config FILE [--node ID [--identity ID]]'],
        operation: ['status {file}', 'local-status {operationId}']
    },
    profiles: 'See references/onboarding.md. For multi-node files, select --node ID --identity ID per BOP/evidence operation (watch: --node only). Include the matching top-level credentialRef label alongside credentials. No automatic secret lookup or default profile.',
    execution: { bop: 'execute {credentials,planFile,password,confirmation:{confirmed:true,planDigest}} --config FILE --allow-agent-secrets', evidence: 'execute {credentials,planFile,file,confirmation:{confirmed:true,planDigest}} --config FILE --allow-agent-secrets', plans: 'prepare --output NEW_PLAN_FILE saves a nonsecret plan. Use the returned confirmationDigest as confirmation.planDigest.' },
    remoteExecution: 'BOP and evidence execute require per-operation chat approval conveyed honestly by the host. The flag and digest cannot prove human authorization. Fixed checked journals prevent automatic replay. DID and enhanced writes remain unavailable. Live checks covered one evidence workflow and BOP testnet activation, transfer, JS deployment and query, not WSS or DID.'
};
function rejectSecrets(value) {
    if (Array.isArray(value)) {
        for (const item of value)
            rejectSecrets(item);
        return;
    }
    if (value && typeof value === 'object')
        for (const [key, item] of Object.entries(value)) {
            assert(!/^(?:private[_-]?key|encPrivateKey|rawPrivateKey|mnemonic|mnemonics|password|oldPassword|newPassword|passphrase|seed|apiKey|apiSecret|api[_-]?key|api[_-]?secret|access[_-]?token|token|authorization)$/iu.test(key), 'SECRET_INPUT', 'Secret input requires an explicitly supported command and --allow-agent-secrets consent.');
            rejectSecrets(item);
        }
}
async function input(path, allowSecrets = false) {
    if (!path)
        return {};
    let content;
    if (path === '-') {
        const chunks = [];
        for await (const chunk of process.stdin)
            chunks.push(Buffer.from(chunk));
        content = Buffer.concat(chunks).toString('utf8');
    }
    else
        content = await readFile(path, 'utf8');
    const value = object(json.parse(content));
    if (!allowSecrets)
        rejectSecrets(value);
    return value;
}
const credentialsSchema = z.object({ apiKey: z.string().min(1), apiSecret: z.string().min(1).optional() }).strict();
const confirmationSchema = z.object({ confirmed: z.literal(true), planDigest: z.string().regex(/^[a-f0-9]{64}$/u) }).strict();
const executionSchemas = {
    bop: z.object({ credentials: credentialsSchema, planFile: z.string().min(1), password: z.string().min(1), confirmation: confirmationSchema }).strict(),
    evidence: z.object({ credentials: credentialsSchema.required(), planFile: z.string().min(1), file: z.string().min(1), confirmation: confirmationSchema }).strict()
};
function scopedDigest(deployment, digest) {
    if (!deployment.identity)
        return digest;
    const { node, environment, identity } = deployment;
    return createHash('sha256').update(stringify({ node, environment, identity, digest })).digest('hex');
}
function bindProfile(deployment, group, command, value) {
    if (!deployment.node || command === 'watch')
        return;
    const { identity } = deployment;
    if (!identity)
        throw new ToolError('IDENTITY_REQUIRED', 'Select --identity on this node with config list.', 'needs_input');
    assert('credentialRef' in identity && identity.role === (group === 'bop' ? 'developer' : 'evidence'), 'PROFILE_ROLE', 'Selected identity does not belong to this platform.');
    if (!(group === 'evidence' && command === 'prepare')) {
        if (value.credentialRef === undefined)
            throw new ToolError('CREDENTIAL_REF', 'Include the selected credentialRef label alongside credentials.', 'needs_input');
        assert(value.credentialRef === identity.credentialRef, 'CREDENTIAL_REF', 'Credential label does not match this identity.');
        delete value.credentialRef;
    }
    if (command === 'account' && value.address === undefined) {
        if (!identity.bid)
            throw new ToolError('ADDRESS', 'Provide the query address or configure the identity bid.', 'needs_input');
        value.address = identity.bid;
    }
    if (command === 'prepare' || command === 'execute' || command === 'local-status') {
        if (group === 'bop' && command !== 'local-status' && !identity.publicKey)
            throw new ToolError('PUBLIC_KEY', 'Configure the publicKey for the selected Keystore identity.', 'needs_input');
        if (!identity.bid)
            throw new ToolError('ADDRESS', 'Configure the selected identity bid or publicKey.', 'needs_input');
        if (command === 'execute')
            return;
        if (group === 'bop' && command === 'prepare') {
            assert(value.publicKey === undefined || value.publicKey === identity.publicKey, 'IDENTITY_MISMATCH', 'Public key differs from the selected identity.');
            value.publicKey = identity.publicKey;
        }
        const source = group === 'bop' && command === 'prepare' ? object(value.transaction) : value;
        const field = group === 'bop' ? 'sourceAddress' : 'address';
        assert(source[field] === undefined || source[field] === identity.bid, 'IDENTITY_MISMATCH', 'Source BID differs from the selected identity.');
        source[field] = identity.bid;
    }
}
async function executeCommand(group, value, deployment) {
    const parsed = executionSchemas[group].safeParse(value);
    if (!parsed.success)
        return { status: 'failed', error: { code: 'CONFIRMATION_INPUT', message: 'Execution requires exact credentials, planFile, per-plan confirmed:true and planDigest, plus password (BOP) or file (evidence).' } };
    const request = parsed.data;
    const secrets = [request.credentials.apiKey, request.credentials.apiSecret, 'password' in request ? request.password : undefined].filter((item) => item !== undefined);
    let evidence;
    try {
        const plan = JSON.parse(await readFile(request.planFile, 'utf8'));
        rejectSecrets(plan);
        const { config, identity } = deployment;
        if (identity)
            assert(group === 'bop' ? plan.publicKey === identity.publicKey : plan.address === identity.bid, 'IDENTITY_MISMATCH', 'Plan does not match the selected identity.');
        const matches = (digest) => scopedDigest(deployment, digest) === request.confirmation.planDigest;
        let result;
        if ('password' in request) {
            const transactions = new BopTransactions(new Bop(config, request.credentials));
            assert(matches(transactions.confirmationDigest(plan)), 'CONFIRMATION_MISMATCH', 'Plan or profile differs from the reviewed plan. Obtain new per-operation approval.');
            result = await transactions.executeKeystoreLocal(plan, request.password, async (summary) => matches(transactions.confirmationDigest(summary)));
        }
        else {
            evidence = new Evidence(config);
            assert(matches(evidence.confirmationDigest(plan)), 'CONFIRMATION_MISMATCH', 'Plan or profile differs from the reviewed plan. Obtain new per-operation approval.');
            await evidence.login(request.credentials.apiKey, request.credentials.apiSecret);
            result = await evidence.executeFileLocal(plan, request.file, async (summary) => matches(evidence.confirmationDigest(summary)));
        }
        return { ...result, data: redact(result.data, secrets) };
    }
    catch (error) {
        const result = failure(error);
        return { ...result, error: result.error ? { code: result.error.code, message: String(redact(result.error.message, secrets)) } : undefined };
    }
    finally {
        evidence?.clearSession();
    }
}
const keystoreSchemas = {
    create: z.object({ algorithm: z.enum(['ED25519', 'SM2']), password: z.string().min(1) }).strict(),
    import: z.object({ privateKey: z.string().min(1), password: z.string().min(1) }).strict(),
    inspect: z.object({ publicKey: z.string().min(1) }).strict(),
    rekey: z.object({ publicKey: z.string().min(1), oldPassword: z.string().min(1), newPassword: z.string().min(1) }).strict()
};
async function keystoreCommand(command, value) {
    try {
        const files = new KeystoreFiles();
        if (command === 'create' || command === 'import') {
            const parsed = keystoreSchemas[command].safeParse(value);
            assert(parsed.success, 'INPUT', 'Invalid Keystore creation or private-key import parameters.');
            const request = parsed.data;
            const created = 'algorithm' in request ? createKeystore(request.algorithm, request.password) : importKeystore(request.privateKey, request.password);
            const saved = await files.save(created.keystore, created.identity.publicKey);
            return { status: 'ok', data: { identity: created.identity, file: saved.file, activated: false, balanceChecked: false, identityVerified: saved.identityVerified } };
        }
        if (command === 'inspect') {
            const parsed = keystoreSchemas.inspect.safeParse(value);
            assert(parsed.success, 'INPUT', 'Keystore inspection accepts only a public key.');
            const loaded = await files.load(parsed.data.publicKey);
            return { status: 'ok', data: { identity: publicIdentity(parsed.data.publicKey), identityVerified: loaded.identityVerified, encryptedFileChecked: true } };
        }
        assert(command === 'rekey', 'COMMAND', 'Unknown Keystore command.');
        const parsed = keystoreSchemas.rekey.safeParse(value);
        assert(parsed.success, 'INPUT', 'Keystore password replacement requires publicKey, oldPassword and newPassword only.');
        const { publicKey, oldPassword, newPassword } = parsed.data;
        return { status: 'ok', data: await files.rekey(publicKey, oldPassword, newPassword) };
    }
    catch (error) {
        return failure(error);
    }
}
const pageInteger = z.union([z.number(), z.bigint(), z.string().regex(/^[0-9]+$/u)]).transform(Number).pipe(z.number().int());
const evidenceReadSchema = z.discriminatedUnion('route', [
    z.object({ route: z.literal('status'), params: z.object({ requestNo: z.string().min(1) }).strict() }).strict(),
    z.object({ route: z.literal('local-status'), params: z.object({ operationId: z.string().uuid() }).strict() }).strict(),
    z.object({ route: z.literal('info'), params: z.object({ requestNo: z.string().min(1) }).strict() }).strict(),
    z.object({ route: z.literal('lookup'), params: z.object({ fileHash: z.string().regex(/^[a-f0-9]{64}$/u) }).strict() }).strict(),
    z.object({ route: z.literal('balance'), params: z.object({}).strict().default({}) }).strict(),
    z.object({ route: z.literal('list'), params: z.object({ currentPage: pageInteger.pipe(z.number().min(1).max(35536)), pageSize: pageInteger.pipe(z.number().min(1).max(100)), source: pageInteger.pipe(z.number().min(0).max(1)).optional() }).strict() }).strict(),
    z.object({ route: z.literal('verify'), params: z.object({ file: z.string().min(1), requestNo: z.string().min(1).optional() }).strict() }).strict(),
    z.object({ route: z.literal('certificate'), params: z.object({ requestNo: z.string().min(1), output: z.string().min(1), lang: z.enum(['cn', 'en']).default('en') }).strict() }).strict()
]);
async function evidenceRead(value, config) {
    const parsed = credentialsSchema.required().safeParse(value.credentials);
    if (!parsed.success)
        return { status: 'failed', error: { code: 'CREDENTIAL', message: 'Evidence requires apiKey and apiSecret only.' } };
    const credentials = parsed.data;
    const secrets = [credentials.apiKey, credentials.apiSecret];
    let evidence;
    try {
        const nonsecret = { ...value };
        delete nonsecret.credentials;
        rejectSecrets(nonsecret);
        const request = evidenceReadSchema.safeParse(nonsecret);
        assert(request.success, 'INPUT', 'Invalid evidence read route or parameters.');
        evidence = new Evidence(config);
        await evidence.login(credentials.apiKey, credentials.apiSecret);
        const { route, params } = request.data;
        let result;
        switch (route) {
            case 'status':
                result = await evidence.status(params.requestNo);
                break;
            case 'local-status':
                result = await evidence.statusLocal(params.operationId);
                break;
            case 'info':
                result = { status: 'ok', data: await evidence.info(params.requestNo) };
                break;
            case 'lookup':
                result = { status: 'ok', data: await evidence.lookup(params.fileHash) };
                break;
            case 'balance':
                result = { status: 'ok', data: await evidence.balance() };
                break;
            case 'list':
                result = { status: 'ok', data: await evidence.list(params.currentPage, params.pageSize, params.source) };
                break;
            case 'verify':
                result = { status: 'ok', data: await evidence.verify(params.file, params.requestNo) };
                break;
            case 'certificate':
                result = { status: 'ok', data: await evidence.certificate(params.requestNo, params.output, params.lang) };
                break;
        }
        return { ...result, data: redact(result.data, secrets) };
    }
    catch (error) {
        const result = failure(error);
        return { ...result, error: result.error ? { code: result.error.code, message: String(redact(result.error.message, secrets)) } : undefined };
    }
    finally {
        evidence?.clearSession();
    }
}
async function bopRead(command, value, deployment) {
    const parsedCredentials = credentialsSchema.safeParse(value.credentials);
    if (!parsedCredentials.success)
        return { status: 'failed', error: { code: 'CREDENTIAL', message: 'Expected credentials with apiKey and optional apiSecret only. No raw validation error was emitted.' } };
    const credentials = parsedCredentials.data;
    const secrets = [credentials.apiKey, credentials.apiSecret].filter((item) => item !== undefined).sort((a, b) => b.length - a.length);
    try {
        const nonsecret = { ...value };
        delete nonsecret.credentials;
        rejectSecrets(nonsecret);
        if (command === 'probe') {
            const result = await probeBopTestnet(nonsecret, credentials);
            return { ...result, data: redact(result.data, secrets), error: result.error ? { ...result.error, message: String(redact(result.error.message, secrets)) } : undefined };
        }
        assert(deployment, 'CONFIG_REQUIRED', 'A confirmed deployment is required.');
        const fields = command === 'prepare' ? ['credentials', 'publicKey', 'transaction'] : command === 'local-status' ? ['credentials', 'sourceAddress', 'hash'] : command === 'account' ? ['credentials', 'address', 'domainId'] : command === 'read' ? ['credentials', 'route', 'params'] : ['credentials', 'params'];
        assert(Object.keys(value).every((key) => fields.includes(key)), 'INPUT', 'Unsupported BOP read input field.');
        const bop = new Bop(deployment.config, credentials);
        if (command === 'prepare') {
            const transactions = new BopTransactions(bop);
            const prepared = await transactions.prepare(value.transaction, text(value.publicKey, 'publicKey'));
            return { status: 'needs_confirmation', data: redact({ ...prepared, confirmationDigest: scopedDigest(deployment, transactions.confirmationDigest(prepared)) }, secrets), nextAction: 'Review the complete target, identity, operations, outgoing amounts, full fee limit and consequences. Obtain explicit per-operation chat approval before execute. No signature or submission was made.', warnings: ['Fee assessment covers a documented JSON projection, not full blob or VM execution. Live platform compatibility has not been verified.'] };
        }
        if (command === 'local-status') {
            const result = await new BopTransactions(bop).statusLocal(text(value.sourceAddress, 'sourceAddress'), text(value.hash, 'hash'));
            return { ...result, data: redact(result.data, secrets) };
        }
        let params = {};
        if (command !== 'account')
            params = value.params === undefined ? {} : object(value.params);
        if (command === 'read')
            assert(typeof value.route === 'string' && Object.hasOwn(readRoutes, value.route), 'COMMAND', 'Unknown BOP read route.');
        if (deployment.config.network.expectedChainId !== undefined && value.route !== 'hello')
            await bop.checkNetwork();
        const data = command === 'account'
            ? await bop.account(text(value.address, 'address'), value.domainId === undefined ? undefined : text(value.domainId, 'domainId'))
            : value.route === 'hello' ? (await bop.hello(params)).response
                : command === 'contract-receipt' ? await bop.contractReceipt(params)
                    : command === 'read' ? await bop.read(value.route, params) : await bop.callContract(params);
        if (value.route === 'query' || value.route === 'discarded') {
            // A transaction list can include project keys other than the caller's.
            const rows = data?.result?.transaction_bases;
            if (Array.isArray(rows))
                for (const row of rows) {
                    if (row && typeof row === 'object' && Object.hasOwn(row, 'api_key'))
                        row.api_key = '[REDACTED]';
                }
        }
        return { status: 'ok', data: redact(data, secrets), warnings: ['Read response only; no transaction was submitted. Check the platform result separately from CLI status.'] };
    }
    catch (error) {
        const result = failure(error);
        return { ...result, error: result.error ? { code: result.error.code, message: String(redact(result.error.message, secrets)) } : undefined };
    }
}
export async function main(args) {
    const parsed = parseArgs({ args, allowPositionals: true, tokens: true, options: { input: { type: 'string' }, config: { type: 'string' }, node: { type: 'string' }, identity: { type: 'string' }, output: { type: 'string' }, help: { type: 'boolean' }, 'allow-agent-secrets': { type: 'boolean' } } });
    const [group, command, ...extra] = parsed.positionals;
    assert(extra.length === 0, 'COMMAND', 'Unexpected positional arguments. Use --input for structured nonsecret values.');
    if (parsed.values.help || !group || group === 'help')
        return { status: 'ok', data: help };
    for (const name of ['config', 'node', 'identity'])
        assert(parsed.tokens.filter((token) => token.kind === 'option' && token.name === name).length <= 1, 'CONFIG', 'Specify each configuration selector only once.');
    const { config, node, identity } = parsed.values;
    const probe = group === 'bop' && command === 'probe';
    if (probe)
        assert(config === undefined && parsed.values.output === undefined, 'CONFIG', 'Testnet probe does not read or save a deployment.');
    const remoteRead = (group === 'bop' && ['read', 'account', 'contract-call', 'contract-receipt', 'prepare', 'local-status'].includes(command ?? '')) || (group === 'evidence' && command === 'read');
    const keystoreSecret = group === 'keystore' && ['create', 'import', 'rekey'].includes(command ?? '');
    const remoteExecute = (group === 'bop' || group === 'evidence') && command === 'execute';
    const watch = group === 'bop' && command === 'watch';
    const useProfile = remoteRead || remoteExecute || (group === 'evidence' && command === 'prepare') || (group === 'config' && command === 'check');
    assert((node === undefined || useProfile || watch) && (identity === undefined || useProfile), 'PROFILE_SCOPE', 'Profile selectors are not supported for this command.');
    const secretCommand = probe || remoteRead || keystoreSecret || remoteExecute;
    assert(!parsed.values['allow-agent-secrets'] || secretCommand, 'SECRET_SCOPE', 'Agent secret consent is supported only for selected BOP/evidence and Keystore commands.');
    if (secretCommand)
        assert(parsed.values['allow-agent-secrets'], 'AGENT_SECRET_CONSENT', 'This command requires explicit --allow-agent-secrets consent. Input may be visible to the agent; it is not a trusted secret-isolated terminal.');
    const deployment = useProfile || watch ? await loadDeployment(config, node, identity) : undefined;
    const value = await input(parsed.values.input, secretCommand);
    if (group === 'config' && command === 'list')
        return { status: 'ok', data: await listProfiles(config) };
    if (group === 'config' && command === 'check' && deployment) {
        const selected = deployment.identity;
        return { status: 'ok', data: { valid: true, networkConnected: false, ...(deployment.node ? {
                    node: deployment.node, environment: deployment.environment, network: deployment.config.network, identity: selected,
                    ...(selected ? { remoteCliEnabled: 'credentialRef' in selected } : {})
                } : {}) } };
    }
    if (deployment)
        bindProfile(deployment, group, command, value);
    if (group === 'keystore')
        return keystoreCommand(command ?? '', value);
    if (remoteExecute)
        return executeCommand(group, value, deployment);
    if (probe || remoteRead) {
        const result = group === 'bop' ? await bopRead(command, value, deployment) : await evidenceRead(value, deployment.config);
        if (group === 'bop' && command === 'prepare' && parsed.values.output && result.status === 'needs_confirmation') {
            const { confirmationDigest: _digest, ...plan } = object(result.data);
            await writeFile(parsed.values.output, stringify(plan), { flag: 'wx', mode: 0o600 });
        }
        return result;
    }
    let data;
    if (group === 'knowledge') {
        if (command === 'sources')
            data = await sources();
        else if (command === 'search')
            data = await search(text(value.query, 'query'));
        else
            throw new ToolError('COMMAND', 'Unknown knowledge command.');
    }
    else if (group === 'offline') {
        switch (command) {
            case 'hash':
                data = await hashFile(text(value.file, 'file'));
                break;
            case 'amount':
                assert((value.amount === undefined) !== (value.units === undefined), 'INPUT', 'Provide exactly one of amount or units as a decimal string.');
                data = value.amount === undefined ? { amount: displayUnits(text(value.units, 'units')) } : { units: units(text(value.amount, 'amount')).toString() };
                break;
            case 'encoding':
                data = { value: encoding(text(value.value, 'value'), text(value.from, 'from'), text(value.to, 'to')) };
                break;
            case 'address':
                data = { valid: validateAddress(text(value.address, 'address')) };
                break;
            case 'public-key':
                data = publicIdentity(text(value.publicKey, 'publicKey'));
                break;
            case 'verify':
                data = { verified: verifySignature(text(value.messageHex, 'messageHex'), text(value.signature, 'signature'), text(value.publicKey, 'publicKey')) };
                break;
            case 'abi-encode':
                data = encodeAbi(value.types, value.values);
                break;
            case 'abi-decode':
                data = decodeAbi(value.types, value.data);
                break;
            case 'abi-ids':
                data = abiIds(text(value.name, 'name'), value.types);
                break;
            case 'abi-call': {
                const { signature, selector } = abiIds(text(value.name, 'name'), value.types);
                data = { signature, data: selector + encodeAbi(value.types, value.values).data.slice(2) };
                break;
            }
            case 'abi-event':
                data = decodeEvent(text(value.name, 'name'), value.types, value.indexed, value.topics, value.data);
                break;
            case 'tx-build':
                data = buildTransaction({ chainId: BOP_CHAIN_ID, ...value });
                break;
            case 'tx-inspect':
                data = inspectTransaction(value.blob, value.expected);
                break;
            default: throw new ToolError('NOT_READY', 'This offline command is not implemented or requires trusted secret interaction.', 'needs_input');
        }
    }
    else if (group === 'bop') {
        if (command === 'watch')
            return new BopSubscriptions(deployment.config).collect(value);
        else if (command === 'routes')
            data = readRoutes;
        else if (command === 'contract-check')
            data = checkJavaScript(text(value.source, 'source'));
        else if (command === 'contract-compile')
            data = compileSolidity(value);
        else
            throw new ToolError('TRUSTED_SESSION_REQUIRED', 'This BOP command is not exposed. Only supported checked writes use execute with per-operation approval; enhanced writes remain unavailable.', 'needs_input');
    }
    else if (group === 'evidence') {
        if (command === 'hash')
            data = await hashFile(text(value.file, 'file'));
        else if (command === 'prepare') {
            const plan = await prepareEvidence(deployment.config, text(value.file, 'file'), text(value.address, 'address'), value.fileName === undefined ? undefined : text(value.fileName, 'fileName'));
            if (parsed.values.output)
                await writeFile(parsed.values.output, stringify(plan), { flag: 'wx', mode: 0o600 });
            return { status: 'needs_confirmation', data: { ...plan, confirmationDigest: scopedDigest(deployment, planDigest(plan)) }, operationId: plan.operationId, ...(plan.contract.confirmed ? {} : { warnings: ['Trial mode: deployment profile is not verified. Writes may consume resources. Unexpected responses require investigation, never automatic resubmission.'] }), nextAction: 'Review target, identity, hash, filename and disclosure consequences. Obtain explicit per-operation chat approval before execute. No submission was made.' };
        }
        else
            throw new ToolError('TRUSTED_SESSION_REQUIRED', 'This evidence command is not exposed. Use prepare and per-operation approved execute for supported submissions.', 'needs_input');
    }
    else if (group === 'operation' && command === 'status')
        data = await operationStatus(text(value.file, 'file'));
    else if (group === 'operation' && command === 'local-status') {
        assert(Object.keys(value).length === 1, 'INPUT', 'Local operation inspection accepts only an operationId.');
        data = await localOperationStatus(text(value.operationId, 'operationId'));
    }
    else if (group === 'did' && command === 'inspect') {
        assert(Object.keys(value).length === 1, 'INPUT', 'Credential inspection accepts only a local file path.');
        return inspectCredentialFile(text(value.file, 'file'));
    }
    else if (group === 'did' && command === 'signature') {
        assert(Object.keys(value).length === 2, 'INPUT', 'Signature checking accepts only a local file path and public key.');
        return checkCredentialSignatureFile(text(value.file, 'file'), text(value.publicKey, 'publicKey'));
    }
    else if (group === 'did' && command === 'status')
        data = { implemented: false, readAdapterImplemented: true, offlineInspectionImplemented: true, offlineSignatureImplemented: true, remoteCliEnabled: false, queries: Object.keys(didReadPaths), routeModes: ['standard', 'issuer-portal'], verification: 'Mock HTTP and isolated strict public-parser type adapter with synthetic identities; no live deployment validation', guidance: 'references/did.md', blockers: ['Published SDK license, dependency engine review and production dependency integration', 'Explicit-consent DID credential CLI integration; human authorization for writes', 'DID write payload/transaction association and final-state verification', 'Complete credential verification against international DDO/TDS/IAM and revocation services'] };
    else
        throw new ToolError('COMMAND', 'Unknown command. Use --help for implemented commands.');
    return { status: 'ok', data };
}
if (process.argv[1]?.endsWith('astron.mjs') || process.argv[1]?.endsWith('cli.js')) {
    let result;
    try {
        result = await main(process.argv.slice(2));
    }
    catch (error) {
        result = failure(error);
    }
    process.stdout.write(`${stringify(result)}\n`);
    if (result.status === 'failed' || result.status === 'indeterminate')
        process.exitCode = 1;
}
