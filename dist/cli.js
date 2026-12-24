import { open, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { parseArgs } from 'node:util';
import { z } from 'zod';
import encryption from '@caict-bif/bif-encryption';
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
import { createDidKeystoreSigner, DidReads, didReadPaths } from './did.js';
import { createDidWriteKeystoreSigner, DidWrites, parseDidWriteAction, readDidWriteRecord } from './did-writes.js';
import { createNativeDidSdk } from './did-vc.js';
import { createBopChainMetadataReader, createBopIssuerDocumentReader, verifyDidCredential, verifyHolderPresentation, verifySelectiveDisclosureCredential } from './did-verify.js';
import { checkCredentialSignatureFile, inspectCredentialFile } from './credential.js';
import { createKeystore, importKeystore } from './keystore.js';
import { KeystoreFiles, localRecordDirectory } from './keystore-files.js';
const help = {
    version: '1.0.1',
    input: 'JSON via --input FILE, or --input - for stdin. Secrets are rejected by default. Selected BOP/evidence/DID commands and Keystore create/import/rekey require explicit --allow-agent-secrets consent; model-visible input is not a secret-isolated channel.',
    commands: {
        knowledge: ['search {query}', 'sources'],
        offline: ['hash {file}', 'amount {amount} OR {units}', 'encoding {value,from,to}', 'public-key {publicKey}', 'address {address}', 'verify {messageHex,signature,publicKey}', 'abi-encode {types,values}', 'abi-decode {types,data}', 'abi-ids {name,types}', 'abi-call {name,types,values}', 'abi-event {name,types,indexed,topics,data}', 'tx-build {sourceAddress,nonce,feeLimitUnits,gasPriceUnits,ceilLedgerSeq,domainId,operations}', 'tx-inspect {blob,expected}'],
        bop: ['routes', 'contract-check {source}', 'contract-compile {language,sources,settings}', 'watch {requests,durationMs,maxEvents} --config FILE (bounded WSS sample, no credentials)', 'probe {family:"astron-international",environment:"testnet",url,address,credentials} --allow-agent-secrets (read-only observation, no saved configuration)', 'read {credentials,route,params?} --config FILE --allow-agent-secrets', 'account {credentials,address,domainId?} --config FILE --allow-agent-secrets', 'contract-call {credentials,params} --config FILE --allow-agent-secrets', 'contract-receipt {credentials,params:{hash,contractAddress?,event?}} --config FILE --allow-agent-secrets', 'prepare {credentials,publicKey,transaction} --config FILE --allow-agent-secrets [--output NEW_PLAN_FILE]', 'execute {credentials,planFile,password,confirmation:{confirmed:true,planDigest}} --config FILE --allow-agent-secrets', 'local-status {credentials,sourceAddress,hash} --config FILE --allow-agent-secrets'],
        evidence: ['hash {file}', 'prepare {file,address,fileName?} --config FILE --output NEW_FILE', 'execute {credentials,planFile,file,confirmation:{confirmed:true,planDigest}} --config FILE --allow-agent-secrets', 'read {credentials,route,params?} --config FILE --allow-agent-secrets (routes: status,local-status,info,lookup,balance,list,verify,certificate)'],
        did: [
            'status',
            'inspect {file}',
            'signature {file,publicKey}',
            'read {publicKey,password,query,...} --config FILE --allow-agent-secrets',
            'prepare {publicKey,action,...} --config FILE [--output NEW_PLAN_FILE]',
            'execute {planFile,password,confirmation:{confirmed:true,planDigest}} --config FILE --allow-agent-secrets',
            'local-status {operationId}',
            'verify {file|credential,issuerPublicKeys?,issuerDocument?,contracts?,credentials?,now?} [--config FILE] [--allow-agent-secrets]',
            'verify-presentation {file|presentation,expectedChallenge,expectedDomain,holderPublicKey,expectedCredentialIds?,now?,maxClockSkewMs?} [--config FILE]',
            'verify-disclosure {file|credential,issuerPublicKey} [--config FILE]'
        ],
        keystore: ['create {algorithm,password} --allow-agent-secrets', 'import {privateKey,password} --allow-agent-secrets', 'import-file {file,publicKey} local console only', 'inspect {publicKey}', 'rekey {publicKey,oldPassword,newPassword} --allow-agent-secrets'],
        config: ['list --config PROFILES', 'check --config FILE [--node ID [--identity ID]]'],
        operation: ['status {file}', 'local-status {operationId}']
    },
    profiles: 'See references/onboarding.md. For multi-node files, select --node ID --identity ID per BOP/evidence/DID operation (watch: --node only). Include the matching top-level credentialRef label alongside BOP/evidence credentials. No automatic secret lookup or default profile.',
    execution: {
        bop: 'execute {credentials,planFile,password,confirmation:{confirmed:true,planDigest}} --config FILE --allow-agent-secrets',
        evidence: 'execute {credentials,planFile,file,confirmation:{confirmed:true,planDigest}} --config FILE --allow-agent-secrets',
        did: 'execute {planFile,password,confirmation:{confirmed:true,planDigest}} --config FILE --allow-agent-secrets',
        plans: 'prepare --output NEW_PLAN_FILE saves a nonsecret plan. Use the returned confirmationDigest as confirmation.planDigest.'
    },
    remoteExecution: 'BOP, evidence and DID execute require per-operation chat approval conveyed honestly by the host. The flag and digest cannot prove human authorization. Fixed checked journals prevent automatic replay. Enhanced BOP writes remain unavailable.'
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
    evidence: z.object({ credentials: credentialsSchema.required(), planFile: z.string().min(1), file: z.string().min(1), confirmation: confirmationSchema }).strict(),
    did: z.object({ planFile: z.string().min(1), password: z.string().min(1), confirmation: confirmationSchema }).strict()
};
const didWritePlanSchema = z.object({
    operationId: z.string().uuid(),
    publicKey: z.string().min(1),
    address: z.string().min(1),
    deployment: z.object({
        network: z.string().min(1),
        platformUrl: z.string().min(1),
        credentialUrl: z.string().min(1),
        revocationUrl: z.string().min(1).optional(),
        routeMode: z.enum(['standard', 'issuer-portal'])
    }).strict(),
    request: z.record(z.string(), z.unknown())
}).strict();
function didPlanDigest(plan) {
    return createHash('sha256').update(stringify(plan)).digest('hex');
}
function keyAlgorithm(publicKey) {
    const type = encryption.getCryptoTypeFromPubKey(publicKey);
    if (type === encryption.CRYPTO_ED25519)
        return 'ED25519';
    if (type === encryption.CRYPTO_SM2)
        return 'SM2';
    throw new ToolError('PUBLIC_KEY', 'Unsupported Astron public key algorithm.');
}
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
    if (group === 'did') {
        if (command === 'verify' || command === 'verify-presentation' || command === 'verify-disclosure') {
            assert(identity.role === 'verifier', 'PROFILE_ROLE', 'Selected identity does not belong to the DID verifier role.');
            return;
        }
        if (command === 'read') {
            const expectedRole = typeof value.query === 'string' && value.query.startsWith('issuer-') ? 'issuer' : typeof value.query === 'string' && value.query.startsWith('holder-') ? 'holder' : undefined;
            assert(expectedRole ? identity.role === expectedRole : identity.role === 'holder' || identity.role === 'issuer', 'PROFILE_ROLE', 'Selected identity does not match this DID read role.');
        }
        else if (command === 'prepare') {
            const expectedRole = value.action === 'holder-apply' ? 'holder' : typeof value.action === 'string' && value.action.startsWith('issuer-') ? 'issuer' : undefined;
            assert(expectedRole ? identity.role === expectedRole : identity.role === 'holder' || identity.role === 'issuer', 'PROFILE_ROLE', 'Selected identity does not match this DID write role.');
        }
        else if (command === 'execute') {
            assert(identity.role === 'holder' || identity.role === 'issuer', 'PROFILE_ROLE', 'Selected identity does not belong to a DID signing role.');
        }
        else {
            throw new ToolError('PROFILE_ROLE', 'Selected identity does not belong to this platform.');
        }
        if (!identity.publicKey)
            throw new ToolError('PUBLIC_KEY', 'Configure the publicKey for the selected Keystore identity.', 'needs_input');
        if (command !== 'execute') {
            assert(value.publicKey === undefined || value.publicKey === identity.publicKey, 'IDENTITY_MISMATCH', 'Public key differs from the selected identity.');
            value.publicKey = identity.publicKey;
        }
        return;
    }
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
function toSafeJsonNumbers(value) {
    if (typeof value === 'bigint') {
        assert(value >= BigInt(Number.MIN_SAFE_INTEGER) && value <= BigInt(Number.MAX_SAFE_INTEGER), 'INPUT', 'Numeric value exceeds safe integer range.');
        return Number(value);
    }
    if (Array.isArray(value))
        return value.map(toSafeJsonNumbers);
    if (value && typeof value === 'object') {
        return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, toSafeJsonNumbers(v)]));
    }
    return value;
}
async function didRead(value, deployment) {
    const password = value.password;
    if (typeof password !== 'string' || password.length === 0) {
        return { status: 'failed', error: { code: 'CREDENTIAL', message: 'DID read requires a Keystore password.' } };
    }
    const secrets = [password];
    try {
        const publicKey = text(value.publicKey, 'publicKey');
        const queryInput = { ...value };
        delete queryInput.publicKey;
        delete queryInput.password;
        rejectSecrets(queryInput);
        const normalizedQuery = toSafeJsonNumbers(queryInput);
        const identity = publicIdentity(publicKey);
        const algorithm = keyAlgorithm(publicKey);
        const loaded = await new KeystoreFiles().load(publicKey);
        const signer = createDidKeystoreSigner({
            keystore: loaded.keystore,
            password,
            publicKey,
            address: identity.address,
            algorithm,
            reviewLogin: () => true
        });
        const result = await new DidReads(deployment.config, createNativeDidSdk()).query(normalizedQuery, signer);
        return { ...result, data: redact(result.data, secrets), error: result.error ? { ...result.error, message: String(redact(result.error.message, secrets)) } : undefined };
    }
    catch (error) {
        const result = failure(error);
        return { ...result, error: result.error ? { code: result.error.code, message: String(redact(result.error.message, secrets)) } : undefined };
    }
}
async function didPrepare(value, deployment, outputPath) {
    const did = deployment.config.did;
    assert(did, 'CONFIG', 'A confirmed international DID deployment is required.');
    const publicKey = text(value.publicKey, 'publicKey');
    const identity = publicIdentity(publicKey);
    keyAlgorithm(publicKey);
    const actionInput = { ...value };
    delete actionInput.publicKey;
    const action = parseDidWriteAction(toSafeJsonNumbers(actionInput));
    const operationId = action.operationId ?? randomUUID();
    const plan = {
        operationId,
        publicKey,
        address: identity.address,
        deployment: {
            network: deployment.config.network.name,
            platformUrl: did.platformUrl,
            credentialUrl: did.credentialUrl,
            ...(did.revocationUrl ? { revocationUrl: did.revocationUrl } : {}),
            routeMode: did.routeMode
        },
        request: { ...action, operationId }
    };
    if (outputPath)
        await writeFile(outputPath, stringify(plan), { flag: 'wx', mode: 0o600 });
    return {
        status: 'needs_confirmation',
        data: { ...plan, confirmationDigest: scopedDigest(deployment, didPlanDigest(plan)) },
        operationId,
        nextAction: 'Review target, identity, action and payload consequences. Obtain explicit per-operation chat approval before did execute. No submission was made.'
    };
}
async function didExecute(value, deployment) {
    const parsed = executionSchemas.did.safeParse(value);
    if (!parsed.success)
        return { status: 'failed', error: { code: 'CONFIRMATION_INPUT', message: 'DID execution requires planFile, password, and confirmation with confirmed:true and planDigest.' } };
    const request = parsed.data;
    const secrets = [request.password];
    try {
        const rawPlan = toSafeJsonNumbers(json.parse(await readFile(request.planFile, 'utf8')));
        rejectSecrets(rawPlan);
        const parsedPlan = didWritePlanSchema.safeParse(rawPlan);
        assert(parsedPlan.success, 'PLAN', 'Invalid DID write plan.');
        const plan = parsedPlan.data;
        const action = parseDidWriteAction(plan.request);
        const identity = publicIdentity(plan.publicKey);
        const algorithm = keyAlgorithm(plan.publicKey);
        assert(plan.address === identity.address && action.operationId === plan.operationId, 'PLAN', 'DID write plan identity or operationId is inconsistent.');
        const did = deployment.config.did;
        assert(did, 'CONFIG', 'A confirmed international DID deployment is required.');
        assert(plan.deployment.network === deployment.config.network.name &&
            plan.deployment.platformUrl === did.platformUrl &&
            plan.deployment.credentialUrl === did.credentialUrl &&
            (plan.deployment.revocationUrl ?? undefined) === did.revocationUrl &&
            plan.deployment.routeMode === did.routeMode, 'CONFIRMATION_MISMATCH', 'Deployment configuration differs from the reviewed DID plan. Obtain new per-operation approval.');
        if (deployment.identity) {
            const expectedRole = action.action === 'holder-apply' ? 'holder' : 'issuer';
            assert(deployment.identity.role === expectedRole, 'PROFILE_ROLE', 'Selected identity role does not match the DID plan action.');
            assert(plan.publicKey === deployment.identity.publicKey && plan.address === deployment.identity.bid, 'IDENTITY_MISMATCH', 'Plan does not match the selected identity.');
        }
        assert(scopedDigest(deployment, didPlanDigest(plan)) === request.confirmation.planDigest, 'CONFIRMATION_MISMATCH', 'Plan or profile differs from the reviewed plan. Obtain new per-operation approval.');
        const loaded = await new KeystoreFiles().load(plan.publicKey);
        const signer = createDidWriteKeystoreSigner({
            keystore: loaded.keystore,
            password: request.password,
            publicKey: plan.publicKey,
            address: identity.address,
            algorithm,
            reviewLogin: () => true,
            confirmSubmit: () => true
        });
        const result = await new DidWrites(deployment.config, createNativeDidSdk()).execute(action, signer);
        return { ...result, data: redact(result.data, secrets), error: result.error ? { ...result.error, message: String(redact(result.error.message, secrets)) } : undefined };
    }
    catch (error) {
        const result = failure(error);
        return { ...result, error: result.error ? { code: result.error.code, message: String(redact(result.error.message, secrets)) } : undefined };
    }
}
async function readDidPayload(value, field) {
    const hasFile = value.file !== undefined;
    const hasInline = value[field] !== undefined;
    assert(hasFile !== hasInline, 'INPUT', `Provide exactly one of file or ${field}.`);
    return hasFile ? await readFile(text(value.file, 'file'), 'utf8') : text(value[field], field);
}
async function consumePresentationNonce(nonce) {
    const dir = await localRecordDirectory('did');
    const digest = createHash('sha256').update(nonce, 'utf8').digest('hex');
    const file = join(dir, `vp-nonce-${digest}.json`);
    try {
        const handle = await open(file, 'wx', 0o600);
        try {
            await handle.writeFile(stringify({ consumedAt: new Date().toISOString() }), 'utf8');
        }
        finally {
            await handle.close();
        }
        return true;
    }
    catch (error) {
        if (error && typeof error === 'object' && 'code' in error && error.code === 'EEXIST')
            return false;
        throw error;
    }
}
async function didVerifyCommand(command, value, deployment, allowAgentSecrets) {
    value = object(toSafeJsonNumbers(value));
    const secrets = [];
    try {
        if (command === 'verify') {
            const allowed = ['file', 'credential', 'issuerPublicKeys', 'issuerDocument', 'contracts', 'credentials', 'now'];
            assert(Object.keys(value).every((key) => allowed.includes(key)), 'INPUT', 'Unsupported DID verify input field.');
            let bop;
            if (value.credentials !== undefined) {
                assert(allowAgentSecrets, 'AGENT_SECRET_CONSENT', 'BOP credentials for DID verification require explicit --allow-agent-secrets consent.');
                const parsedCredentials = credentialsSchema.safeParse(value.credentials);
                if (!parsedCredentials.success)
                    return { status: 'failed', error: { code: 'CREDENTIAL', message: 'Expected credentials with apiKey and optional apiSecret only.' } };
                secrets.push(parsedCredentials.data.apiKey);
                if (parsedCredentials.data.apiSecret)
                    secrets.push(parsedCredentials.data.apiSecret);
                assert(deployment?.config.bop, 'CONFIG_REQUIRED', 'BOP credentials verification requires --config with a confirmed bop endpoint.');
                bop = new Bop(deployment.config, parsedCredentials.data);
            }
            const nonsecret = { ...value };
            delete nonsecret.credentials;
            rejectSecrets(nonsecret);
            const credential = await readDidPayload(nonsecret, 'credential');
            let issuerPublicKeys;
            if (nonsecret.issuerPublicKeys !== undefined) {
                assert(Array.isArray(nonsecret.issuerPublicKeys) && nonsecret.issuerPublicKeys.every((item) => typeof item === 'string'), 'INPUT', 'issuerPublicKeys must be an array of strings.');
                issuerPublicKeys = nonsecret.issuerPublicKeys;
            }
            let contracts;
            if (nonsecret.contracts !== undefined) {
                const parsedContracts = z.object({ iam: z.string().min(1).optional(), tds: z.string().min(1).optional(), ddo: z.string().min(1).optional() }).strict().safeParse(nonsecret.contracts);
                assert(parsedContracts.success, 'INPUT', 'Invalid contracts override.');
                contracts = parsedContracts.data;
            }
            let now;
            if (nonsecret.now !== undefined) {
                now = new Date(text(nonsecret.now, 'now'));
                assert(!Number.isNaN(now.getTime()), 'INPUT', 'now must be a valid ISO timestamp.');
            }
            const issuerDocumentReader = nonsecret.issuerDocument !== undefined
                ? { get: async () => nonsecret.issuerDocument }
                : bop ? createBopIssuerDocumentReader(bop, contracts?.ddo) : undefined;
            const metadataReader = bop ? createBopChainMetadataReader(bop) : undefined;
            const result = await verifyDidCredential({
                credential,
                revocationUrl: deployment?.config.did?.revocationUrl,
                issuerPublicKeys,
                issuerDocumentReader,
                metadataReader,
                contracts: contracts ? { iam: contracts.iam, tds: contracts.tds } : undefined,
                now
            });
            return { ...result, data: redact(result.data, secrets), error: result.error ? { ...result.error, message: String(redact(result.error.message, secrets)) } : undefined };
        }
        if (command === 'verify-presentation') {
            const allowed = ['file', 'presentation', 'expectedChallenge', 'expectedDomain', 'holderPublicKey', 'expectedCredentialIds', 'now', 'maxClockSkewMs'];
            assert(Object.keys(value).every((key) => allowed.includes(key)), 'INPUT', 'Unsupported DID verify-presentation input field.');
            const presentation = await readDidPayload(value, 'presentation');
            let expectedCredentialIds;
            if (value.expectedCredentialIds !== undefined) {
                assert(Array.isArray(value.expectedCredentialIds) && value.expectedCredentialIds.every((item) => typeof item === 'string'), 'INPUT', 'expectedCredentialIds must be an array of strings.');
                expectedCredentialIds = value.expectedCredentialIds;
            }
            let now;
            if (value.now !== undefined) {
                now = new Date(text(value.now, 'now'));
                assert(!Number.isNaN(now.getTime()), 'INPUT', 'now must be a valid ISO timestamp.');
            }
            let maxClockSkewMs;
            if (value.maxClockSkewMs !== undefined) {
                assert(typeof value.maxClockSkewMs === 'number' && Number.isFinite(value.maxClockSkewMs) && value.maxClockSkewMs >= 0, 'INPUT', 'maxClockSkewMs must be a non-negative number.');
                maxClockSkewMs = value.maxClockSkewMs;
            }
            return await verifyHolderPresentation({
                presentation,
                expectedChallenge: text(value.expectedChallenge, 'expectedChallenge'),
                expectedDomain: text(value.expectedDomain, 'expectedDomain'),
                holderPublicKey: text(value.holderPublicKey, 'holderPublicKey'),
                expectedCredentialIds,
                consumeNonce: consumePresentationNonce,
                now,
                maxClockSkewMs
            });
        }
        assert(command === 'verify-disclosure', 'COMMAND', 'Unknown DID verification command.');
        const allowed = ['file', 'credential', 'issuerPublicKey'];
        assert(Object.keys(value).every((key) => allowed.includes(key)), 'INPUT', 'Unsupported DID verify-disclosure input field.');
        const credential = await readDidPayload(value, 'credential');
        return verifySelectiveDisclosureCredential({
            credential,
            issuerPublicKey: text(value.issuerPublicKey, 'issuerPublicKey')
        });
    }
    catch (error) {
        const result = failure(error);
        return { ...result, error: result.error ? { code: result.error.code, message: String(redact(result.error.message, secrets)) } : undefined };
    }
}
async function localImport(file, publicKey) {
    let identity;
    try {
        identity = publicIdentity(publicKey);
    }
    catch {
        return failure(new ToolError('INPUT', 'The expected public key is invalid.'));
    }
    if (!process.stderr.isTTY || !process.stdin.isTTY || typeof process.stdin.setRawMode !== 'function')
        return failure(new ToolError('LOCAL_CONSOLE', 'Run import-file in your own interactive terminal.'));
    const tty = process.stdin;
    const cancel = () => new ToolError('LOCAL_CONSOLE', 'Import cancelled or passwords invalid.');
    let first;
    let line = '';
    let pendingLf = false;
    const readPassword = (prompt) => new Promise((resolve, reject) => {
        const onData = (chunk) => {
            for (const ch of String(chunk)) {
                const code = ch.charCodeAt(0);
                if (code === 10 && pendingLf) {
                    pendingLf = false;
                    continue;
                }
                if (code === 13 || code === 10) {
                    pendingLf = code === 13;
                    tty.off('data', onData);
                    const value = line;
                    line = '';
                    resolve(value);
                    return;
                }
                if (code === 3) {
                    tty.off('data', onData);
                    reject(cancel());
                    return;
                }
                if (code === 8 || code === 127)
                    line = Array.from(line).slice(0, -1).join('');
                else if (code < 32 || line.length + ch.length > 256) {
                    tty.off('data', onData);
                    reject(cancel());
                    return;
                }
                else
                    line += ch;
            }
        };
        console.error(prompt);
        tty.on('data', onData);
    });
    try {
        tty.setRawMode(true);
        if (!tty.isRaw)
            throw cancel();
        tty.setEncoding('utf8');
        first = await readPassword('Import for ' + identity.address + '. New password (12-256 characters, hidden):');
        if (first.length < 12)
            throw cancel();
        const second = await readPassword('Repeat password:');
        if (second !== first)
            throw cancel();
        return { status: 'ok', data: await new KeystoreFiles().importFile(file, publicKey, first) };
    }
    catch (error) {
        return failure(error);
    }
    finally {
        try {
            tty.setRawMode(false);
        }
        catch { /* restore is best effort */ }
        try {
            tty.pause();
        }
        catch { /* restore is best effort */ }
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
    if (group === 'keystore' && command === 'import-file') {
        try {
            assert(args.length === 4 && args[2] === '--input' && args[3] !== '-', 'INPUT', 'Use only --input with a local request file.');
            assert(typeof parsed.values.input === 'string' && parsed.values.input.length > 0, 'INPUT', 'Provide a local request file with --input.');
            let raw;
            try {
                raw = await readFile(parsed.values.input, 'utf8');
            }
            catch {
                throw new ToolError('INPUT', 'The local request file could not be read.');
            }
            let decoded;
            try {
                decoded = JSON.parse(raw.replace(/^﻿/u, ''));
            }
            catch {
                throw new ToolError('INPUT', 'The local request file is not valid JSON.');
            }
            const request = z.object({ file: z.string().min(1), publicKey: z.string().min(1) }).strict().safeParse(decoded);
            assert(request.success, 'INPUT', 'Expected file and publicKey only.');
            return localImport(request.data.file, request.data.publicKey);
        }
        catch (error) {
            return failure(error);
        }
    }
    const probe = group === 'bop' && command === 'probe';
    if (probe)
        assert(config === undefined && parsed.values.output === undefined, 'CONFIG', 'Testnet probe does not read or save a deployment.');
    const didVerify = group === 'did' && ['verify', 'verify-presentation', 'verify-disclosure'].includes(command ?? '');
    const remoteRead = (group === 'bop' && ['read', 'account', 'contract-call', 'contract-receipt', 'prepare', 'local-status'].includes(command ?? '')) || (group === 'evidence' && command === 'read') || (group === 'did' && command === 'read');
    const keystoreSecret = group === 'keystore' && ['create', 'import', 'rekey'].includes(command ?? '');
    const remoteExecute = (group === 'bop' || group === 'evidence' || group === 'did') && command === 'execute';
    const watch = group === 'bop' && command === 'watch';
    const useProfile = remoteRead || remoteExecute || ((group === 'evidence' || group === 'did') && command === 'prepare') || (group === 'config' && command === 'check') || (didVerify && config !== undefined);
    assert((node === undefined || useProfile || watch) && (identity === undefined || useProfile), 'PROFILE_SCOPE', 'Profile selectors are not supported for this command.');
    const secretCommand = probe || remoteRead || keystoreSecret || remoteExecute;
    const optionalSecretCommand = group === 'did' && command === 'verify';
    assert(!parsed.values['allow-agent-secrets'] || secretCommand || optionalSecretCommand, 'SECRET_SCOPE', 'Agent secret consent is supported only for selected BOP/evidence/DID and Keystore commands.');
    if (secretCommand)
        assert(parsed.values['allow-agent-secrets'], 'AGENT_SECRET_CONSENT', 'This command requires explicit --allow-agent-secrets consent. Input may be visible to the agent; it is not a trusted secret-isolated terminal.');
    const deployment = useProfile || watch ? await loadDeployment(config, node, identity) : undefined;
    const allowSecrets = secretCommand || (optionalSecretCommand && Boolean(parsed.values['allow-agent-secrets']));
    const value = await input(parsed.values.input, allowSecrets);
    if (group === 'config' && command === 'list')
        return { status: 'ok', data: await listProfiles(config) };
    if (group === 'config' && command === 'check' && deployment) {
        const selected = deployment.identity;
        return { status: 'ok', data: { valid: true, networkConnected: false, ...(deployment.node ? {
                    node: deployment.node, environment: deployment.environment, network: deployment.config.network, identity: selected,
                    ...(selected ? { remoteCliEnabled: true } : {})
                } : {}) } };
    }
    if (deployment)
        bindProfile(deployment, group, command, value);
    if (group === 'keystore')
        return keystoreCommand(command ?? '', value);
    if (remoteExecute)
        return group === 'did' ? didExecute(value, deployment) : executeCommand(group, value, deployment);
    if (probe || remoteRead) {
        const result = group === 'bop' ? await bopRead(command, value, deployment) : group === 'did' ? await didRead(value, deployment) : await evidenceRead(value, deployment.config);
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
    else if (group === 'did' && command === 'prepare')
        return didPrepare(value, deployment, parsed.values.output);
    else if (group === 'did' && command === 'local-status') {
        assert(Object.keys(value).length === 1, 'INPUT', 'Local DID operation inspection accepts only an operationId.');
        data = await readDidWriteRecord(text(value.operationId, 'operationId'));
    }
    else if (didVerify)
        return didVerifyCommand(command, value, deployment, Boolean(parsed.values['allow-agent-secrets']));
    else if (group === 'did' && command === 'status')
        data = {
            implemented: true,
            readAdapterImplemented: true,
            writeAdapterImplemented: true,
            verificationImplemented: true,
            offlineInspectionImplemented: true,
            offlineSignatureImplemented: true,
            remoteCliEnabled: true,
            queries: Object.keys(didReadPaths),
            writeActions: ['holder-apply', 'issuer-create-template', 'issuer-issue', 'issuer-reject', 'issuer-revoke'],
            routeModes: ['standard', 'issuer-portal'],
            verification: 'Native zero-dependency DID/VC adapter verified with mock HTTP, synthetic identity tests, and end-to-end live international issuer-portal deployment (reads, writes, one-time download, selective disclosure, holder presentation, and full BOP-backed VC + revocation verification)',
            guidance: 'references/did.md',
            limitations: [
                'Remote DID commands with Keystore passwords or BOP credentials require --allow-agent-secrets consent; model-visible input is not a secret-isolated terminal',
                'DID writes require per-operation prepare/execute confirmation; confirmation flags and digests do not prove human authorization',
                'Other international deployments, standard route mode, and custom template schemas still require per-deployment verification using user-supplied endpoints and approved credentials'
            ]
        };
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
