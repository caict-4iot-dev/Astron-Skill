import { createHash, randomUUID } from 'node:crypto';
import { mkdir, open, readdir, readFile, rename, unlink } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import { Bop, jsDeploymentAddress } from './bop.js';
import { assert, object, stringify, ToolError, uint, type Result } from './core.js';
import { publicIdentity, validateAddress, verifySignature } from './offline.js';
import { buildTransaction, feeProjection, inspectTransaction, type TransactionPlan } from './transactions.js';
import { checkLocalRecord, KeystoreFiles, localBopAccountDirectory, localRecordDirectory } from './keystore-files.js';
import { signKeystoreTransaction } from './keystore.js';

const feeWarning = 'Fee assessment covers the documented JSON projection only. The gateway is bound to the reviewed plan, not the signed blob. This is not a complete simulation or a guarantee of execution.';
type Prepared = {
  version: 1;
  target: ReturnType<Bop['target']>;
  publicKey: string;
  transaction: TransactionPlan;
  blob: string;
  hash: string;
  fee: Awaited<ReturnType<Bop['estimateTransaction']>>;
};
type RecordState = {
  jsDeployment?: true;
  version: 1;
  target: Prepared['target'];
  sourceAddress: string;
  domainId: '0';
  hash: string;
  createdAt: string;
  status: 'pending' | 'indeterminate' | 'ok' | 'failed';
};
type Signer = (blob: string) => Promise<string>;

function hash(blob: string): string { return createHash('sha256').update(Buffer.from(blob, 'hex')).digest('hex'); }
function accountId(chainId: string, sourceAddress: string, domainId: string): string {
  return createHash('sha256').update(stringify({ family: 'astron-international', chainId, sourceAddress, domainId })).digest('hex');
}

// Older account directory hashes included hello.network_id, which new configurations need not know.
async function accountDirectories(root: string): Promise<string[]> {
  const entries = await readdir(root, { withFileTypes: true });
  return entries.filter((entry) => /^[a-f0-9]{64}$/u.test(entry.name)).map((entry) => {
    assert(entry.isDirectory(), 'JOURNAL', 'Expected a local account directory.');
    return join(root, entry.name);
  });
}

async function readOptional(path: string, checked = false): Promise<unknown | undefined> {
  try {
    if (checked) await checkLocalRecord(path);
    return JSON.parse(await readFile(path, 'utf8')) as unknown;
  }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw new ToolError('JOURNAL', 'Cannot read the local operation record. Do not delete it or submit again.');
  }
}

async function exclusive(path: string, value: unknown, checked = false): Promise<void> {
  const file = await open(path, 'wx', 0o600);
  try {
    if (checked) await checkLocalRecord(path);
    await file.writeFile(stringify(value)); await file.sync();
  }
  finally { await file.close(); }
}

async function replace(path: string, value: unknown, checked = false): Promise<void> {
  const temporary = `${path}.${randomUUID()}.tmp`;
  try {
    await exclusive(temporary, value, checked);
    if (checked) await readOptional(path, true);
    await rename(temporary, path);
  }
  finally { await unlink(temporary).catch(() => undefined); }
}

export class BopTransactions {
  constructor(private readonly bop: Bop) {}

  async executeLocal(value: Prepared, confirm: (summary: Prepared & { warning: string }) => Promise<boolean>, sign: Signer): Promise<Result> {
    return this.execute(value, await localRecordDirectory('bop'), confirm, sign, true);
  }

  // The host supplies per-operation human authorization; this callback cannot prove it.
  async executeKeystoreLocal(value: Prepared, password: string, confirm: (summary: Prepared & { warning: string }) => Promise<boolean>): Promise<Result> {
    const prepared = this.bind(value);
    const files = new KeystoreFiles();
    try {
      return await this.executeLocal(prepared, confirm, async (blob) => {
        const loaded = await files.load(prepared.publicKey);
        return signKeystoreTransaction(loaded.keystore, password, prepared.publicKey, blob, prepared.transaction);
      });
    } finally { password = ''; }
  }

  private bind(value: Prepared): Prepared {
    const built = inspectTransaction(value.blob, value.transaction);
    assert(value.version === 1 && stringify(value.target) === stringify(this.bop.target()) && built.transaction.chainId === value.target.chainId && hash(built.blob) === value.hash, 'PLAN', 'Prepared transaction belongs to another deployment, network or blob.');
    assert(publicIdentity(value.publicKey).address === built.transaction.sourceAddress, 'SIGNER', 'Only a single source-account master key is supported.');
    feeProjection(built.transaction);
    assert(value.fee.scope === 'documented-projection-not-complete-blob' && uint(value.fee.actualFeeUnits) <= BigInt(built.transaction.feeLimitUnits), 'PLAN', 'Invalid fee assessment.');
    uint(value.fee.gasUnits);
    return {
      version: 1, target: this.bop.target(), publicKey: value.publicKey,
      transaction: built.transaction, blob: built.blob, hash: value.hash,
      fee: { actualFeeUnits: uint(value.fee.actualFeeUnits).toString(), gasUnits: uint(value.fee.gasUnits).toString(), scope: value.fee.scope }
    };
  }

  confirmationDigest(value: unknown): string {
    const prepared = this.bind(value as Prepared);
    return createHash('sha256').update(stringify(prepared)).digest('hex');
  }

  private async preflight(transaction: TransactionPlan, publicKey: string): Promise<void> {
    assert(transaction.chainId === this.bop.target().chainId && transaction.domainId === '0', 'NETWORK_MISMATCH', 'Unsupported BOP transaction chain_id or domain. Omit chainId to use the protocol default.');
    assert(publicIdentity(publicKey).address === transaction.sourceAddress, 'SIGNER', 'The signer must be the source-account master key.');
    const network = await this.bop.checkNetwork();
    assert(uint(network.hash_type, 'hash_type') === 0n, 'HASH_TYPE', 'This submission workflow supports only the verified SHA-256 transaction hash profile.');
    const result = await this.bop.account(transaction.sourceAddress, transaction.domainId);
    assert(result.hasXinghuo, 'XINGHUO_REQUIRED', 'Confirmed zero balance. Apply for Xinghuo personally in the configured BOP console; the skill cannot apply or fund the account.');
    const account = result.account;
    assert(account.address === transaction.sourceAddress, 'ACCOUNT_QUERY', 'Account response does not identify the requested source address.');
    assert(account.domainid === undefined || String(account.domainid) === transaction.domainId, 'ACCOUNT_QUERY', 'Account response belongs to another domain.');
    assert(result.nextNonce === transaction.nonce, 'NONCE_CHANGED', 'Source nonce changed or does not match. Prepare and confirm a new transaction.');
    const privilege = object(account.priv);
    const thresholds = object(privilege.thresholds);
    assert((privilege.signers === undefined || (Array.isArray(privilege.signers) && privilege.signers.length === 0)) && (thresholds.type_thresholds === undefined || (Array.isArray(thresholds.type_thresholds) && thresholds.type_thresholds.length === 0)), 'SIGNER_SCOPE', 'Custom signer lists or operation thresholds are not supported by this single-master-key workflow.');
    assert(uint(thresholds.tx_threshold, 'tx_threshold') > 0n && uint(privilege.master_weight, 'master_weight') >= uint(thresholds.tx_threshold), 'SIGNER_WEIGHT', 'The master key cannot meet the transaction threshold.');
    const outgoing = transaction.operations.reduce((sum, op) => sum + BigInt(op.kind === 'transfer' || op.kind === 'contract-call' ? op.amountUnits : op.kind === 'account-activate' || op.kind === 'contract-deploy' ? op.initBalanceUnits : '0'), 0n);
    assert(BigInt(result.balanceUnits) >= outgoing + BigInt(transaction.feeLimitUnits), 'BALANCE', 'Balance must cover all outgoing amounts plus the full explicit fee limit.');
    assert(await this.bop.latestLedgerSeq(transaction.domainId) < BigInt(transaction.ceilLedgerSeq), 'TRANSACTION_EXPIRED', 'Absolute ledger ceiling has been reached. Reprepare and confirm; do not silently extend it.');
  }

  async prepare(value: unknown, publicKey: string): Promise<Prepared> {
    const built = buildTransaction({ chainId: this.bop.target().chainId, ...object(value) });
    feeProjection(built.transaction);
    await this.preflight(built.transaction, publicKey);
    const fee = await this.bop.estimateTransaction(built.transaction);
    return { version: 1, target: this.bop.target(), publicKey, transaction: built.transaction, blob: built.blob, hash: hash(built.blob), fee };
  }

  // Internal workflow; agent-secret consent does not establish human authorization for writes.
  async execute(value: Prepared, journalDirectory: string, confirm: (summary: Prepared & { warning: string }) => Promise<boolean>, sign: Signer, checked = false): Promise<Result> {
    const prepared = this.bind(value);
    const account = accountId(prepared.target.chainId, prepared.transaction.sourceAddress, prepared.transaction.domainId);
    const directory = checked ? await localBopAccountDirectory(account) : join(journalDirectory, account);
    if (!checked) await mkdir(directory, { recursive: true, mode: 0o700 });
    const lock = join(directory, 'execution.lock');
    try { await exclusive(lock, { hash: prepared.hash }, checked); }
    catch { throw new ToolError('ACCOUNT_BUSY', 'Another execution or a stale execution lock exists. Query saved state before any manual recovery.'); }
    try {
      const currentPath = join(directory, 'current.json');
      for (const candidate of await accountDirectories(journalDirectory)) {
        const current = await readOptional(join(candidate, 'current.json'), checked);
        if (current === undefined) continue;
        const previousHash = object(current).hash;
        assert(typeof previousHash === 'string' && /^[a-f0-9]{64}$/u.test(previousHash), 'JOURNAL', 'Invalid account journal pointer.');
        const previous = this.record(await readOptional(join(candidate, `${previousHash}.json`), checked));
        assert(previous.hash === previousHash && basename(candidate) === accountId(previous.target.chainId, previous.sourceAddress, previous.domainId), 'JOURNAL', 'Account pointer does not match its operation record.');
        if (previous.sourceAddress !== prepared.transaction.sourceAddress) continue;
        assert(previous.status === 'ok' || previous.status === 'failed', 'ACCOUNT_PENDING', 'A prior submission is unresolved. Query it before another transaction from this account.');
      }
      const recordPath = join(directory, `${prepared.hash}.json`);
      assert(await readOptional(recordPath, checked) === undefined, 'REPLAY', 'This transaction already has a local record. Query it; never replay it.');
      await this.preflight(prepared.transaction, prepared.publicKey);
      const fee = await this.bop.estimateTransaction(prepared.transaction);
      assert(stringify(fee) === stringify(prepared.fee), 'FEE_CHANGED', 'Fee assessment changed. Prepare and confirm again.');
      if (await confirm({ ...this.bind(prepared), warning: feeWarning }) !== true) return { status: 'cancelled', data: { hash: prepared.hash } };
      const signature = await sign(prepared.blob);
      assert(verifySignature(prepared.blob, signature, prepared.publicKey), 'SIGNATURE', 'The signer returned a signature for different bytes or a different key.');
      // Recheck after signing; a separate wallet can still race the nonce after this read.
      await this.preflight(prepared.transaction, prepared.publicKey);
      const [op] = prepared.transaction.operations;
      const record: RecordState = {
        ...(prepared.transaction.operations.length === 1 && op?.kind === 'contract-deploy' && op.contractType === 'javascript' ? { jsDeployment: true } : {}),
        version: 1, target: prepared.target, sourceAddress: prepared.transaction.sourceAddress, domainId: '0',
        hash: prepared.hash, createdAt: new Date().toISOString(), status: 'indeterminate'
      };
      try {
        await exclusive(recordPath, record, checked);
        await replace(currentPath, { hash: prepared.hash }, checked);
      } catch { throw new ToolError('JOURNAL', 'Cannot persist the pre-submission record and account pointer. Nothing was submitted.'); }
      const result = await this.bop.submitTransaction(prepared.blob, prepared.transaction, prepared.publicKey, signature);
      try { await replace(recordPath, { ...record, status: result.status }, checked); }
      catch { return { status: 'indeterminate', data: { hash: prepared.hash, recordPath }, warnings: ['Receipt persistence failed. Preserve the original record and query; never resubmit.'] }; }
      return { ...result, data: { hash: prepared.hash, recordPath }, warnings: [feeWarning] };
    } finally { await unlink(lock); }
  }

  private record(value: unknown): RecordState {
    const raw = object(value);
    const target = object(raw.target);
    assert(raw.version === 1 && raw.domainId === '0' && typeof raw.sourceAddress === 'string' && validateAddress(raw.sourceAddress) && typeof raw.hash === 'string' && /^[a-f0-9]{64}$/u.test(raw.hash) && ['pending', 'indeterminate', 'ok', 'failed'].includes(String(raw.status)) && typeof raw.createdAt === 'string', 'JOURNAL', 'Unrecognized transaction record.');
    assert(typeof target.chainId === 'string' && /^(0|[1-9][0-9]*)$/u.test(target.chainId) && typeof target.network === 'string' && typeof target.endpoint === 'string', 'JOURNAL', 'Invalid recorded deployment.');
    return {
      version: 1, target: { network: target.network, chainId: target.chainId, endpoint: target.endpoint },
      ...(raw.jsDeployment === true ? { jsDeployment: true } : {}),
      sourceAddress: raw.sourceAddress, domainId: '0', hash: raw.hash, createdAt: raw.createdAt, status: raw.status as RecordState['status']
    };
  }

  async status(recordPath: string): Promise<Result> {
    return this.savedStatus(recordPath, false, this.record(await readOptional(recordPath)));
  }

  async statusLocal(sourceAddress: string, transactionHash: string): Promise<Result> {
    assert(validateAddress(sourceAddress) && /^[a-f0-9]{64}$/u.test(transactionHash), 'JOURNAL', 'Expected a source address and transaction hash.');
    for (const directory of await accountDirectories(await localRecordDirectory('bop'))) {
      const path = join(directory, `${transactionHash}.json`);
      const value = await readOptional(path, true);
      if (value === undefined) continue;
      const record = this.record(value);
      assert(record.sourceAddress === sourceAddress, 'JOURNAL', 'Transaction record belongs to another account.');
      return this.savedStatus(path, true, record);
    }
    throw new ToolError('JOURNAL', 'No local transaction record for this account and hash.');
  }

  private async savedStatus(recordPath: string, checked: boolean, initial: RecordState): Promise<Result> {
    assert(basename(recordPath) === `${initial.hash}.json`, 'JOURNAL', 'Record filename does not match the saved transaction hash.');
    assert(basename(dirname(recordPath)) === accountId(initial.target.chainId, initial.sourceAddress, initial.domainId), 'JOURNAL', 'Record directory does not match the saved chain and account.');
    const lock = join(dirname(recordPath), 'execution.lock');
    try { await exclusive(lock, { hash: initial.hash }, checked); }
    catch { throw new ToolError('ACCOUNT_BUSY', 'Account execution or reconciliation is already active, or a stale lock needs manual recovery.'); }
    try { return await this.reconcile(recordPath, checked); }
    finally { await unlink(lock); }
  }

  private async reconcile(recordPath: string, checked: boolean): Promise<Result> {
    const record = this.record(await readOptional(recordPath, checked));
    const target = this.bop.target();
    assert(record.target.endpoint === target.endpoint && record.target.network === target.network, 'JOURNAL', 'Record belongs to another deployment. No network query or record update was performed.');
    const network = await this.bop.checkNetwork();
    if (record.target.chainId !== target.chainId) {
      assert(network.network_id !== undefined && uint(network.network_id, 'network_id').toString() === record.target.chainId, 'NETWORK_MISMATCH', 'Legacy transaction record does not match hello.network_id.');
    }
    assert(uint(network.hash_type, 'hash_type') === 0n, 'HASH_TYPE', 'Unsupported transaction hash profile.');
    const response = object(await this.bop.read('getTransactionHistory', { hash: record.hash, domainid: record.domainId }));
    const code = uint(response.error_code, 'error_code');
    const unknown: Result = { status: 'indeterminate', data: { hash: record.hash, recordPath }, nextAction: 'No final on-chain result was established. Keep the record and query later; do not replay.' };
    if (code === 4n) return unknown;
    assert(code === 0n && response.success !== false, 'HISTORY_QUERY', 'Transaction history query failed; no final state can be inferred.');
    const transactions = object(response.result).transactions;
    assert(Array.isArray(transactions), 'HISTORY_QUERY', 'Missing transaction history list.');
    const matching = transactions.map(object).filter((tx) => typeof tx.hash === 'string' && tx.hash.toLowerCase() === record.hash);
    if (matching.length === 0) return unknown;
    assert(matching.length === 1, 'HISTORY_QUERY', 'Conflicting transaction history records.');
    const tx = matching[0]!;
    if (tx.blob !== undefined) assert(typeof tx.blob === 'string' && /^(?:[a-f0-9]{2})+$/iu.test(tx.blob) && hash(tx.blob) === record.hash, 'HISTORY_QUERY', 'History blob does not match the saved transaction hash.');
    const ledger = uint(tx.ledger_seq, 'ledger_seq');
    const resultCode = uint(tx.error_code, 'error_code');
    const chainFailures = [6n, 7n, 90n, 91n, 93n, 94n, 97n, 98n, 99n, 100n, 101n, 102n, 103n, 106n, 111n, 120n, 121n, 144n, 146n, 151n, 152n, 153n, 154n, 155n, 156n, 161n, 170n, 180n, 181n, 184n];
    if (ledger === 0n || (resultCode !== 0n && !chainFailures.includes(resultCode))) return unknown;
    const status = resultCode === 0n ? 'ok' : 'failed';
    const contractAddress = status === 'ok' && record.jsDeployment ? jsDeploymentAddress(tx.error_desc) : undefined;
    const actualFeeUnits = tx.actual_fee === undefined ? undefined : uint(tx.actual_fee, 'actual_fee').toString();
    assert((record.status !== 'ok' && record.status !== 'failed') || record.status === status, 'HISTORY_QUERY', 'History conflicts with a previously recorded final result.');
    try { await replace(recordPath, { ...record, status }, checked); }
    catch { return { ...unknown, warnings: ['Final chain response could not be persisted. The account remains blocked until reconciliation succeeds.'] }; }
    return { status, data: { hash: record.hash, recordPath, ledgerSeq: ledger.toString(), errorCode: resultCode.toString(), ...(actualFeeUnits && { actualFeeUnits }), ...(contractAddress && { contractAddress }) }, ...(status === 'failed' ? { error: { code: 'TRANSACTION_FAILED', message: 'The transaction was recorded on-chain with a nonzero execution result.' } } : {}) };
  }
}
