import { createHash } from 'node:crypto';
import { decodeEvent } from './abi.js';
import { assert, displayUnits, failure, json, object, text, uint } from './core.js';
import { BOP_CHAIN_ID, bopProbeSchema, configSchema } from './config.js';
import { endpoint, Http } from './http.js';
import { publicIdentity, validateAddress, verifySignature } from './offline.js';
import { buildTransaction, feeProjection, inspectTransaction } from './transactions.js';
// A simulated event follows the charged call as a separate type-8 envelope.
function isCallLog(item, address) {
    if (Object.keys(item).length !== 1 || !item.transaction_env)
        return false;
    const env = object(item.transaction_env);
    const tx = object(env.transaction);
    if (Object.keys(env).length !== 1 || tx.source_address !== address || tx.nonce_type !== 0n || tx.max_ledger_seq !== 0n ||
        typeof tx.nonce !== 'bigint' || Object.keys(tx).length !== 5 || !Array.isArray(tx.operations) || tx.operations.length !== 1)
        return false;
    const op = object(tx.operations[0]);
    if (op.type !== 8n || Object.keys(op).length !== 2)
        return false;
    const log = object(op.log);
    return Object.keys(log).length === 3 && Array.isArray(log.topics) && log.topics.length === 1 && log.topic === log.topics[0] &&
        typeof log.topic === 'string' && /^[a-fA-F0-9]{64}$/u.test(log.topic) && Array.isArray(log.datas) && log.datas.length === 1 &&
        typeof log.datas[0] === 'string' && /^[a-fA-F0-9]{64}$/u.test(log.datas[0]);
}
// The HK gateway puts deployment metadata in error_desc even on success.
function deploymentMetadata(value, vm) {
    if (typeof value !== 'string')
        return;
    try {
        const items = json.parse(value);
        if (!Array.isArray(items) || items.length !== 1)
            return;
        const [item] = items;
        const matches = vm === 'javascript' ? item.vm_type === 0n && Object.keys(item).length === 3 :
            item.vm_type === 1n && Object.keys(item).length === 4 && typeof item.contract_evm_address === 'string' && /^[a-fA-F0-9]{48}$/u.test(item.contract_evm_address);
        return matches && item.operation_index === 0n &&
            typeof item.contract_address === 'string' && validateAddress(item.contract_address)
            ? { contractAddress: String(item.contract_address), ...(vm === 'evm' && { evmAddress: String(item.contract_evm_address) }) } : undefined;
    }
    catch {
        return;
    }
}
export function jsDeploymentAddress(value) {
    return deploymentMetadata(value, 'javascript')?.contractAddress;
}
export const readRoutes = {
    hello: { path: 'hello', fields: [] },
    getAccount: { path: 'getAccount', fields: ['address', 'domainid', 'height', 'key'] },
    getAccountBase: { path: 'getAccountBase', fields: ['address', 'domainid'] },
    getAccountMetaData: { path: 'getAccountMetaData', fields: ['address', 'key', 'domainid'] },
    getLedger: { path: 'getLedger', fields: ['seq', 'domainid', 'with_validator', 'with_leader'] },
    getTransactionHistory: { path: 'getTransactionHistory', fields: ['hash', 'domainid', 'ledger_seq', 'start', 'limit'] },
    query: { path: 'query', fields: ['bid', 'hash', 'tx_id', 'start_time', 'end_time', 'tx_type', 'page', 'page_size', 'ledger_seq'] },
    getTransactionCache: { path: 'getTransactionCache', fields: ['pool_type', 'domainid', 'limit', 'hash', 'address'] },
    discarded: { path: 'query/discard', fields: ['hash', 'page', 'page_size'] },
    getTxCacheSize: { path: 'getTxCacheSize', fields: [] },
    permitStatus: { path: 'data/query/status', fields: ['requestNo'], group: 'permit', post: true },
    permitDetail: { path: 'data/query/detail', fields: ['requestNo'], group: 'permit', post: true },
    enhancedResult: { path: 'tx/queryByTxId', fields: ['tx_id'], group: 'enhance' },
    contractAddress: { path: 'tx/query/contractAddress', fields: ['hash'], group: 'enhance' }
};
function checkQuery(response, code, message) {
    const status = code === 'NETWORK_QUERY' && response.error_code === undefined ? 0n : uint(response.error_code, 'error_code');
    assert((response.success === undefined || response.success === true) && status === 0n, code, status > 0n && status <= 9999n ? `${message} BOP error_code=${status}.` : message);
}
class BopReads {
    gateway;
    http;
    credentials;
    constructor(gateway, credentials, http = new Http()) {
        this.gateway = gateway;
        this.http = http;
        assert(/^[A-Za-z0-9_-]+$/.test(credentials.apiKey), 'CREDENTIAL', 'API key has an unsupported path format.');
        this.credentials = { ...credentials };
    }
    url(group, path) {
        return endpoint(this.gateway.url, `${group}/${encodeURIComponent(this.credentials.apiKey)}/${path}`);
    }
    headers() { return this.credentials.apiSecret ? { 'api-secret': this.credentials.apiSecret } : {}; }
    async read(name, params = {}) {
        const route = readRoutes[name];
        assert(route, 'COMMAND', 'Unknown BOP read operation.');
        const fields = route.fields;
        for (const [key, value] of Object.entries(params)) {
            assert(fields.includes(key), 'INPUT', `Unsupported parameter: ${key}. Use documented wire names.`);
            assert(typeof value === 'string' || typeof value === 'boolean' || typeof value === 'bigint' || (typeof value === 'number' && Number.isSafeInteger(value)), 'INPUT', `Invalid query value for ${key}.`);
        }
        if (['getAccount', 'getAccountBase', 'getAccountMetaData'].includes(name))
            text(params.address, 'address');
        if (name === 'permitStatus' || name === 'permitDetail')
            text(params.requestNo, 'requestNo');
        if (name === 'enhancedResult')
            text(params.tx_id, 'tx_id');
        if (name === 'contractAddress')
            text(params.hash, 'hash');
        if (name === 'query') {
            assert(uint(params.page, 'page') > 0n && uint(params.page_size, 'page_size') > 0n, 'INPUT', 'Positive page and page_size are required.');
            if (params.bid !== undefined || params.tx_id !== undefined)
                assert(['0', '1'].includes(String(params.tx_type)), 'INPUT', 'tx_type is required with bid or tx_id.');
        }
        if (name === 'getTransactionCache')
            assert(['0', '1'].includes(String(params.pool_type)), 'INPUT', 'pool_type must be 0 or 1.');
        const url = this.url('group' in route ? route.group : 'base', route.path);
        if ('post' in route)
            return this.http.data(url, 'POST', params, this.headers());
        for (const [key, value] of Object.entries(params))
            url.searchParams.set(key, String(value));
        return this.http.data(url, 'GET', undefined, this.headers());
    }
    async hello(params = {}) {
        const response = object(await this.read('hello', params));
        checkQuery(response, 'NETWORK_QUERY', 'Network information query failed.');
        return { response, info: 'result' in response ? object(response.result) : response };
    }
    async latestLedgerSeq(domainId) {
        const ledger = object(await this.read('getLedger', domainId === undefined ? {} : { domainid: domainId }));
        checkQuery(ledger, 'LEDGER_QUERY', 'Latest ledger query failed.');
        return uint(object(object(ledger.result).header).seq, 'seq');
    }
    async account(address, domainId) {
        const raw = object(await this.read('getAccount', { address, ...(domainId === undefined ? {} : { domainid: uint(domainId, 'domainId').toString() }) }));
        checkQuery(raw, 'ACCOUNT_QUERY', 'Account query failed. This is not evidence of zero balance.');
        const account = object(raw.result);
        assert(account.address === undefined || account.address === address, 'ACCOUNT_QUERY', 'Account response identifies another or invalid address. This is not evidence of zero balance.');
        assert(domainId === undefined || account.domainid === undefined || String(account.domainid) === domainId, 'ACCOUNT_QUERY', 'Account response identifies another or invalid domain. This is not evidence of zero balance.');
        const balance = account.balance === undefined && account.address === address ? 0n : uint(account.balance, 'balance');
        const nonce = account.nonce === undefined ? 0n : uint(account.nonce, 'nonce');
        return {
            address, balanceUnits: balance.toString(), balance: displayUnits(balance), hasXinghuo: balance > 0n,
            nextNonce: (nonce + 1n).toString(),
            ...(balance === 0n ? { action: 'Apply for Xinghuo personally in the configured BOP console. The skill cannot apply or automatically fund this account.', applicationUrl: this.gateway.applicationUrl } : {}), account
        };
    }
}
// First contact is observation only: no Config, writable Bop or trusted network is created.
export async function probeBopTestnet(value, credentials) {
    const target = bopProbeSchema.safeParse(value);
    assert(target.success && validateAddress(target.data.address), 'INPUT', 'Provide an international testnet HTTPS gateway and a valid BID.');
    const { url, address } = target.data;
    const reader = new BopReads({ url }, credentials);
    const data = { networkVerified: false };
    let stage = 'hello';
    try {
        const { info } = await reader.hello();
        if (info.network_id !== undefined)
            data.observedNetworkId = uint(info.network_id, 'network_id').toString();
        if (info.hash_type !== undefined)
            data.hashType = uint(info.hash_type, 'hash_type').toString();
        stage = 'getLedger';
        data.ledgerSeq = (await reader.latestLedgerSeq()).toString();
        stage = 'getAccount';
        const { account, ...summary } = await reader.account(address);
        data.account = {
            ...summary, addressMatched: account.address === address,
            ...(account.nonce === undefined ? {} : { nonce: String(account.nonce) }),
            ...(typeof account.auth_transfer === 'boolean' ? { authTransfer: account.auth_transfer } : {})
        };
        return { status: 'ok', data, warnings: ['Observation only. Confirm the gateway URL independently. No transaction was submitted.'] };
    }
    catch (error) {
        return { ...failure(error), data: { ...data, failedAt: stage } };
    }
}
export class Bop extends BopReads {
    config;
    constructor(config, credentials, http = new Http()) {
        const parsed = configSchema.safeParse(config);
        assert(parsed.success && parsed.data.bop, 'CONFIG', 'A confirmed international BOP deployment is required.');
        super(parsed.data.bop, credentials, http);
        this.config = parsed.data;
    }
    target() {
        return { network: this.config.network.name, chainId: BOP_CHAIN_ID, endpoint: this.config.bop.url };
    }
    async hello(params = {}) {
        const result = await super.hello(params);
        const pin = this.config.network.expectedChainId;
        if (pin !== undefined)
            assert(result.info.network_id !== undefined && uint(result.info.network_id, 'network_id').toString() === pin, 'NETWORK_MISMATCH', 'hello.network_id does not match the configured network ID.');
        return result;
    }
    async checkNetwork() {
        return (await this.hello()).info;
    }
    async estimateTransaction(value) {
        const tx = buildTransaction(value).transaction;
        const response = object(await this.http.data(this.url('base', 'testTransaction'), 'POST', { items: [{ transaction_json: feeProjection(tx), signature_number: 1 }] }, this.headers()));
        assert(response.success !== false && uint(response.error_code, 'error_code') === 0n, 'FEE_QUERY', 'Fee assessment failed. No transaction was submitted.');
        const result = object(response.result);
        assert(Array.isArray(result.txs) && result.txs.length > 0, 'FEE_QUERY', 'Fee assessment has no transaction results.');
        let fee = 0n;
        let gas = 0n;
        const vm = result.txs.length === 1 && tx.operations.length === 1 && tx.operations[0]?.kind === 'contract-deploy'
            ? tx.operations[0].contractType : undefined;
        const call = tx.operations.length === 1 && tx.operations[0]?.kind === 'contract-call' ? tx.operations[0] : undefined;
        for (const [index, item] of result.txs.entries()) {
            const tx = object(item);
            if (call && index === 1 && result.txs.length === 2 && isCallLog(tx, call.destAddress))
                continue;
            assert((tx.error_code === undefined || uint(tx.error_code) === 0n) && (tx.error_desc === undefined || tx.error_desc === '' || tx.error_desc === 'ok' || (vm && deploymentMetadata(tx.error_desc, vm) !== undefined)), 'FEE_QUERY', 'Fee assessment contains a failed or unrecognized transaction result.');
            fee += uint(tx.actual_fee, 'actual_fee');
            gas += uint(tx.gas, 'gas');
        }
        assert(fee <= BigInt(tx.feeLimitUnits), 'FEE_LIMIT', 'Estimated fee exceeds the explicit fee limit. Reprepare and confirm a new plan; no automatic fee increase.');
        return { actualFeeUnits: fee.toString(), gasUnits: gas.toString(), scope: 'documented-projection-not-complete-blob' };
    }
    // Internal adapter only. Human confirmation and durable recording belong to BopTransactions.
    async submitTransaction(blob, expected, publicKey, signature) {
        const tx = inspectTransaction(blob, expected);
        assert(tx.transaction.chainId === BOP_CHAIN_ID, 'NETWORK_MISMATCH', 'Unsupported BOP transaction chain_id.');
        assert(publicIdentity(publicKey).address === tx.transaction.sourceAddress, 'SIGNER', 'Only the source account master key is supported.');
        assert(verifySignature(blob, signature, publicKey), 'SIGNATURE', 'Signature does not cover the reviewed transaction bytes.');
        const hash = createHash('sha256').update(Buffer.from(blob, 'hex')).digest('hex');
        try {
            const response = object(await this.http.data(this.url('base', 'submitTransaction'), 'POST', { items: [{ transaction_blob: blob, signatures: [{ public_key: publicKey, sign_data: signature }] }] }, this.headers(), true));
            assert(response.success !== false, 'SUBMISSION', 'Conflicting submission receipt.');
            assert(Array.isArray(response.results) && response.results.length === 1, 'SUBMISSION', 'Unrecognized submission receipt.');
            const receipt = object(response.results[0]);
            const code = uint(receipt.error_code, 'error_code');
            if (code === 0n && uint(response.success_count, 'success_count') === 1n && typeof receipt.hash === 'string' && receipt.hash.toLowerCase() === hash) {
                return { status: 'pending', data: { hash }, nextAction: 'Query the saved hash. Acceptance is not on-chain success.' };
            }
        }
        catch { /* The journal and locally computed hash remain authoritative for reconciliation. */ }
        return { status: 'indeterminate', data: { hash }, nextAction: 'Query the saved hash. Do not replay or automatically sign a replacement.' };
    }
    async confirmedOperation(hash) {
        assert(typeof hash === 'string' && /^[a-f0-9]{64}$/u.test(hash), 'HASH', 'Expected a lowercase transaction hash.');
        const response = object(await this.read('getTransactionHistory', { hash, domainid: '0' }));
        checkQuery(response, 'HISTORY_QUERY', 'Transaction history query failed.');
        const rows = object(response.result).transactions;
        assert(Array.isArray(rows), 'HISTORY_QUERY', 'Missing transaction list.');
        const matches = rows.map(object).filter(row => row.hash === hash);
        const row = matches[0];
        assert(matches.length === 1 && row && uint(row.error_code) === 0n && uint(row.ledger_seq) > 0n, 'RECEIPT', 'Expected one successful on-chain transaction for the requested hash.');
        const tx = object(row.transaction);
        assert(Array.isArray(tx.operations) && tx.operations.length === 1, 'RECEIPT', 'Expected a single operation.');
        return { hash, row, tx, op: object(tx.operations[0]), ledgerSeq: uint(row.ledger_seq).toString() };
    }
    async contractReceipt(params) {
        const { hash, ledgerSeq, op, row } = await this.confirmedOperation(params.hash);
        if (params.event === undefined) {
            assert(Object.keys(params).length === 1 && op.type === 1n && object(object(op.create_account).contract).type === 1n, 'RECEIPT', 'Expected an EVM deployment.');
            const metadata = deploymentMetadata(row.error_desc, 'evm');
            assert(metadata, 'RECEIPT', 'Missing valid EVM deployment addresses.');
            return { hash, ledgerSeq, ...metadata };
        }
        const event = object(params.event);
        const contractAddress = text(params.contractAddress, 'contractAddress');
        assert(Object.keys(params).length === 3 && Object.keys(event).length === 3 && validateAddress(contractAddress) && op.type === 7n && object(op.pay_coin).dest_address === contractAddress, 'RECEIPT', 'Expected a call to the selected contract.');
        const children = row.contract_tx_hashes;
        assert(Array.isArray(children) && children.length === 1 && children[0] !== hash, 'RECEIPT', 'Expected one linked child transaction.');
        const child = await this.confirmedOperation(children[0]);
        assert(child.ledgerSeq === ledgerSeq && child.tx.source_address === contractAddress && child.op.type === 8n, 'RECEIPT', 'Event source, ledger or operation mismatch.');
        const log = object(child.op.log);
        assert(Array.isArray(log.topics) && log.topics.length === 1 && typeof log.topic === 'string' && log.topic === log.topics[0] && Array.isArray(log.datas) && log.datas.length === 1 && typeof log.datas[0] === 'string' && /^[a-f0-9]{64}$/iu.test(log.datas[0]), 'RECEIPT', 'Expected one topic and one ABI data word.');
        const decoded = decodeEvent(text(event.name, 'name'), event.types, event.indexed, [`0x${log.topic}`], `0x${log.datas[0]}`);
        return { hash, ledgerSeq, contractAddress, childHash: child.hash, ...decoded };
    }
    async callContract(params) {
        const allowed = ['contract_address', 'input', 'source_address', 'code', 'contract_balance', 'fee_limit', 'gas_price', 'domain_id'];
        assert(Object.keys(params).every((key) => allowed.includes(key)), 'INPUT', 'Unsupported callContract parameter.');
        text(params.contract_address, 'contract_address');
        text(params.input, 'input');
        return this.http.data(this.url('base', 'callContract'), 'POST', { ...params, opt_type: 2 }, this.headers());
    }
}
