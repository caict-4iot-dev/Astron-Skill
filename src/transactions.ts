import { createRequire } from 'node:module';
import { z } from 'zod';
import { assert, object, stringify, ToolError, uint } from './core.js';
import { validateAddress } from './offline.js';

type Writer = { writeInt64: (field: number, value: string | number) => void; writeInt64String: (field: number, value: string) => void; getResultBuffer(): Uint8Array };
type Reader = { readInt64(): string | number; readInt64String(): string; getError(): boolean };
type Message = { toObject(): unknown; serializeBinaryToWriter(writer: Writer): void };
type PayCoin = Message & { setDestAddress(value: string): void; setAmount(value: string): void; setInput(value: string): void };
type Contract = Message & { setType(value: number): void; setPayload(value: string): void };
type Threshold = Message & { setTxThreshold(value: string): void };
type Privilege = Message & { setMasterWeight(value: string): void; setThresholds(value: Threshold): void };
type CreateAccount = Message & { setDestAddress(value: string): void; setContract(value: Contract): void; setPriv(value: Privilege): void; setInitBalance(value: string): void; setInitInput(value: string): void };
type SetMetadata = Message & { setKey(value: string): void; setValue(value: string): void; setVersion(value: string): void; setDeleteFlag(value: boolean): void };
type Operation = Message & { setType(value: number): void; setPayCoin(value: PayCoin): void; setCreateAccount(value: CreateAccount): void; setSetMetadata(value: SetMetadata): void };
type Transaction = Message & { setSourceAddress(value: string): void; setNonce(value: string): void; setFeeLimit(value: string): void; setGasPrice(value: string): void; setCeilLedgerSeq(value: string): void; setChainId(value: string): void; setDomainId(value: number): void; setOperationsList(value: Operation[]): void };
const require = createRequire(import.meta.url);
const { chain_pb: protocol } = require('@caict/bif-protocol') as { chain_pb: {
  Transaction: { new(): Transaction; deserializeBinaryFromReader(message: Transaction, reader: Reader): Transaction };
  Operation: new() => Operation;
  OperationPayCoin: new() => PayCoin;
  Contract: new() => Contract;
  AccountThreshold: new() => Threshold;
  AccountPrivilege: new() => Privilege;
  OperationCreateAccount: new() => CreateAccount;
  OperationSetMetadata: new() => SetMetadata;
} };
const protobuf = require('google-protobuf') as { BinaryWriter: new() => Writer; BinaryReader: new(bytes: Uint8Array) => Reader };

const decimal = z.string().regex(/^(?:0|[1-9]\d*)$/u).max(19).pipe(z.string().refine((value) => BigInt(value) <= 9223372036854775807n, 'Exceeds signed int64.'));
const positive = decimal.refine((value) => value !== '0', 'Must be positive.');
const address = z.string().refine((value) => value.length > 0 && validateAddress(value), 'Invalid Astron BID address.');
const utf8 = z.string().max(1048576).refine((value) => Buffer.byteLength(value) <= 1048576 && Buffer.from(value).toString('utf8') === value, 'Expected lossless UTF-8 text, at most 1 MiB.');
const operationSchema = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('transfer'), destAddress: address, amountUnits: decimal }).strict(),
  z.object({ kind: z.literal('contract-call'), destAddress: address, amountUnits: decimal, input: utf8.refine((value) => value.length > 0, 'Call input cannot be empty.') }).strict(),
  z.object({ kind: z.literal('account-activate'), destAddress: address, initBalanceUnits: decimal }).strict(),
  z.object({ kind: z.literal('contract-deploy'), contractType: z.enum(['javascript', 'evm']), payload: utf8.refine((value) => value.trim().length > 0, 'Contract code cannot be empty.'), initBalanceUnits: decimal, initInput: utf8 }).strict(),
  z.object({ kind: z.literal('set-metadata'), key: utf8.refine((value) => Buffer.byteLength(value) >= 1 && Buffer.byteLength(value) <= 1024, 'Key must be 1..1024 UTF-8 bytes.'), value: utf8.refine((value) => Buffer.byteLength(value) <= 256000, 'Value exceeds 256000 UTF-8 bytes.'), version: decimal, deleteFlag: z.boolean() }).strict()
]);
const transactionSchema = z.object({
  sourceAddress: address,
  nonce: positive,
  feeLimitUnits: positive,
  gasPriceUnits: positive,
  ceilLedgerSeq: positive,
  chainId: decimal,
  domainId: decimal.pipe(z.string().refine((value) => BigInt(value) <= 2147483647n, 'Exceeds signed int32.')),
  operations: z.array(operationSchema).min(1).max(100)
}).strict();
export type TransactionPlan = z.infer<typeof transactionSchema>;

function plan(value: unknown): TransactionPlan {
  const result = transactionSchema.safeParse(value);
  assert(result.success, 'TRANSACTION_INPUT', 'Provide explicit BID addresses, domainId, positive nonce/fees/absolute ceiling height and 1..100 supported operations. Integers must be canonical decimal strings within protocol ranges; extra fields are forbidden.');
  return result.data;
}

function message(value: TransactionPlan): Transaction {
  const tx = new protocol.Transaction();
  tx.setSourceAddress(value.sourceAddress);
  tx.setNonce(value.nonce);
  tx.setFeeLimit(value.feeLimitUnits);
  tx.setGasPrice(value.gasPriceUnits);
  tx.setCeilLedgerSeq(value.ceilLedgerSeq);
  if (value.chainId !== '0') tx.setChainId(value.chainId);
  if (value.domainId !== '0') tx.setDomainId(Number(value.domainId));
  tx.setOperationsList(value.operations.map((item) => {
    const operation = new protocol.Operation();
    if (item.kind === 'contract-deploy' || item.kind === 'account-activate') {
      const threshold = new protocol.AccountThreshold();
      threshold.setTxThreshold('1');
      const privilege = new protocol.AccountPrivilege();
      // New ordinary accounts use master weight 1; contract accounts use 0. Neither allows custom privileges.
      privilege.setThresholds(threshold);
      const create = new protocol.OperationCreateAccount();
      if (item.kind === 'account-activate') {
        privilege.setMasterWeight('1');
        create.setDestAddress(item.destAddress);
      } else {
        const contract = new protocol.Contract();
        contract.setType(item.contractType === 'javascript' ? 0 : 1);
        contract.setPayload(item.payload);
        create.setContract(contract);
        if (item.initInput !== '') create.setInitInput(item.initInput);
      }
      create.setPriv(privilege);
      if (item.initBalanceUnits !== '0') create.setInitBalance(item.initBalanceUnits);
      operation.setType(1);
      operation.setCreateAccount(create);
    } else if (item.kind === 'set-metadata') {
      const metadata = new protocol.OperationSetMetadata();
      metadata.setKey(item.key);
      metadata.setValue(item.value);
      if (item.version !== '0') metadata.setVersion(item.version);
      metadata.setDeleteFlag(item.deleteFlag);
      operation.setType(4);
      operation.setSetMetadata(metadata);
    } else {
      const pay = new protocol.OperationPayCoin();
      pay.setDestAddress(item.destAddress);
      if (item.amountUnits !== '0') pay.setAmount(item.amountUnits);
      if (item.kind === 'contract-call') pay.setInput(item.input);
      operation.setType(7);
      operation.setPayCoin(pay);
    }
    return operation;
  }));
  return tx;
}

function serialize(tx: Transaction): Buffer {
  const writer = new protobuf.BinaryWriter();
  // Generated int64 methods use Number; override only this writer/reader instance.
  writer.writeInt64 = (field, value) => writer.writeInt64String(field, String(value));
  tx.serializeBinaryToWriter(writer);
  const bytes = Buffer.from(writer.getResultBuffer());
  assert(bytes.length <= 1048576, 'TRANSACTION_SIZE', 'Transaction exceeds the supported 1 MiB limit.');
  return bytes;
}

function integer(value: unknown): string { return uint(value).toString(); }

function decodedPlan(tx: Transaction): TransactionPlan {
  const raw = object(tx.toObject());
  const supported = ['sourceAddress', 'nonce', 'feeLimit', 'gasPrice', 'ceilLedgerSeq', 'chainId', 'domainId', 'operationsList'];
  const defaults: Record<string, unknown> = { exprCondition: '', metadata: '', addressPrefix: '', rawSourceAddress: '', nonceType: 0, maxLedgerSeq: 0 };
  assert(Object.entries(raw).every(([key, value]) => supported.includes(key) || (key in defaults && (value === defaults[key] || (key === 'maxLedgerSeq' && value === '0')))), 'TRANSACTION_UNSUPPORTED', 'Unsupported transaction fields or nonce mode.');
  assert(Array.isArray(raw.operationsList), 'TRANSACTION_DATA', 'Missing operation list.');
  const operations = raw.operationsList.map((item: unknown) => {
    const op = object(item);
    const payload = op.type === 1 ? 'createAccount' : op.type === 4 ? 'setMetadata' : op.type === 7 ? 'payCoin' : undefined;
    assert(payload !== undefined && op[payload] !== undefined && Object.entries(op).every(([key, value]) => key === 'type' || key === payload || value === undefined || (['sourceAddress', 'metadata', 'rawSourceAddress'].includes(key) && value === '')), 'TRANSACTION_UNSUPPORTED', 'Only supported transfer, call, activation, deployment and account metadata operations are allowed. Permission changes, hidden payloads and operation-level overrides are forbidden.');
    if (op.type === 1) {
      const create = object(op.createAccount);
      const privilege = object(create.priv);
      const thresholds = object(privilege.thresholds);
      assert(Object.keys(create).every((key) => ['destAddress', 'contract', 'priv', 'metadatasList', 'initBalance', 'initInput', 'destPublicKey', 'rawDestAddress'].includes(key)) && create.destPublicKey === '' && create.rawDestAddress === '' && Array.isArray(create.metadatasList) && create.metadatasList.length === 0, 'TRANSACTION_UNSUPPORTED', 'Account creation cannot set a public key, raw address or embedded metadata.');
      const deployment = create.contract !== undefined;
      assert(Object.keys(privilege).every((key) => ['masterWeight', 'signersList', 'thresholds'].includes(key)) && integer(privilege.masterWeight) === (deployment ? '0' : '1') && Array.isArray(privilege.signersList) && privilege.signersList.length === 0 && Object.keys(thresholds).every((key) => ['txThreshold', 'typeThresholdsList'].includes(key)) && integer(thresholds.txThreshold) === '1' && Array.isArray(thresholds.typeThresholdsList) && thresholds.typeThresholdsList.length === 0, 'TRANSACTION_UNSUPPORTED', 'Account creation requires fixed privileges: master weight 1 for activation or 0 for deployment, transaction threshold 1, no signers or operation thresholds.');
      if (!deployment) {
        assert(create.initInput === '', 'TRANSACTION_UNSUPPORTED', 'Account activation cannot contain contract initialization input.');
        return { kind: 'account-activate', destAddress: create.destAddress, initBalanceUnits: integer(create.initBalance) };
      }
      assert(create.destAddress === '', 'TRANSACTION_UNSUPPORTED', 'Deployment cannot set a destination address.');
      const contract = object(create.contract);
      assert(Object.keys(contract).every((key) => ['type', 'payload', 'version'].includes(key)) && (contract.type === 0 || contract.type === 1) && integer(contract.version) === '0', 'TRANSACTION_UNSUPPORTED', 'Only JavaScript/EVM contract deployment with default contract version is supported.');
      return { kind: 'contract-deploy', contractType: contract.type === 0 ? 'javascript' : 'evm', payload: contract.payload, initBalanceUnits: integer(create.initBalance), initInput: create.initInput };
    }
    if (op.type === 4) {
      const metadata = object(op.setMetadata);
      assert(Object.keys(metadata).every((key) => ['key', 'value', 'version', 'deleteFlag'].includes(key)), 'TRANSACTION_UNSUPPORTED', 'Unsupported account metadata fields.');
      return { kind: 'set-metadata', key: metadata.key, value: metadata.value, version: integer(metadata.version), deleteFlag: metadata.deleteFlag };
    }
    const pay = object(op.payCoin);
    assert(Object.keys(pay).every((key) => ['destAddress', 'amount', 'input', 'rawDestAddress'].includes(key)) && pay.rawDestAddress === '' && typeof pay.input === 'string', 'TRANSACTION_UNSUPPORTED', 'Unsupported PAY_COIN fields or raw destination address.');
    return { kind: pay.input === '' ? 'transfer' : 'contract-call', destAddress: pay.destAddress, amountUnits: integer(pay.amount), ...(pay.input === '' ? {} : { input: pay.input }) };
  });
  return plan({ sourceAddress: raw.sourceAddress, nonce: integer(raw.nonce), feeLimitUnits: integer(raw.feeLimit), gasPriceUnits: integer(raw.gasPrice), ceilLedgerSeq: integer(raw.ceilLedgerSeq), chainId: integer(raw.chainId), domainId: integer(raw.domainId), operations });
}

export function buildTransaction(value: unknown): { transaction: TransactionPlan; blob: string; bytes: number; signed: false; networkChecked: false } {
  const transaction = plan(value);
  const bytes = serialize(message(transaction));
  return { transaction, blob: bytes.toString('hex'), bytes: bytes.length, signed: false, networkChecked: false };
}

export function feeProjection(value: unknown): Record<string, unknown> {
  const tx = plan(value);
  assert(tx.domainId === '0', 'FEE_SCOPE', 'The documented fee endpoint does not define domain routing. Nonzero domains are not supported by this workflow.');
  const operations = tx.operations.map((op) => {
    if (op.kind === 'set-metadata') {
      assert(!op.deleteFlag, 'FEE_SCOPE', 'Metadata deletion is not defined by the documented fee endpoint.');
      return { type: 4, set_metadata: { key: op.key, value: op.value, version: BigInt(op.version) } };
    }
    if (op.kind === 'account-activate' || op.kind === 'contract-deploy') {
      return { type: 1, create_account: {
        ...(op.kind === 'account-activate' ? { dest_address: op.destAddress } : { contract: { type: op.contractType === 'javascript' ? 0 : 1, payload: op.payload }, init_input: op.initInput }),
        init_balance: BigInt(op.initBalanceUnits), priv: { master_weight: op.kind === 'account-activate' ? 1 : 0, thresholds: { tx_threshold: 1 } }
      } };
    }
    return { type: 7, pay_coin: { dest_address: op.destAddress, amount: BigInt(op.amountUnits), ...(op.kind === 'contract-call' ? { input: op.input } : {}) } };
  });
  // This is the documented fee projection, not a full simulation of the blob.
  return { source_address: tx.sourceAddress, nonce: BigInt(tx.nonce), fee_limit: BigInt(tx.feeLimitUnits), gas_price: BigInt(tx.gasPriceUnits), ceil_ledger_seq: BigInt(tx.ceilLedgerSeq), operations };
}

export function inspectTransaction(blob: unknown, expected: unknown): ReturnType<typeof buildTransaction> {
  assert(typeof blob === 'string' && /^(?:[a-fA-F0-9]{2})+$/u.test(blob) && blob.length <= 2097152, 'TRANSACTION_HEX', 'Expected complete hexadecimal unsigned transaction bytes without 0x, at most 1 MiB.');
  const bytes = Buffer.from(blob, 'hex');
  let transaction: TransactionPlan;
  try {
    const reader = new protobuf.BinaryReader(bytes);
    reader.readInt64 = () => reader.readInt64String();
    transaction = decodedPlan(protocol.Transaction.deserializeBinaryFromReader(new protocol.Transaction(), reader));
    assert(!reader.getError(), 'TRANSACTION_DATA', 'Malformed transaction bytes.');
  } catch (error) {
    if (error instanceof ToolError) throw error;
    throw new ToolError('TRANSACTION_DATA', 'Unable to decode the supported transaction format.');
  }
  const built = buildTransaction(transaction);
  assert(built.blob === bytes.toString('hex'), 'TRANSACTION_CANONICAL', 'Unknown, duplicate, reordered, noncanonical or unsupported transaction fields. No bytes may be silently discarded.');
  assert(stringify(transaction) === stringify(plan(expected)), 'TRANSACTION_MISMATCH', 'Decoded transaction does not match the complete expected plan, including all operations and amounts.');
  return built;
}
