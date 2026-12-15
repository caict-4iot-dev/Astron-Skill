import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import encryption from '@caict-bif/bif-encryption';
import { buildTransaction, inspectTransaction } from '../dist/transactions.js';

const require = createRequire(import.meta.url);
const { chain_pb: protocol } = require('@caict/bif-protocol');
const protobuf = require('google-protobuf');
const source = encryption.privateKeyManagerByKey(encryption.getEncPrivateKeyByRaw(Array(32).fill(5), encryption.CRYPTO_ED25519)).encAddress;
const destination = encryption.privateKeyManagerByKey(encryption.getEncPrivateKeyByRaw(Array(32).fill(6), encryption.CRYPTO_ED25519)).encAddress;
const plan = { sourceAddress: source, nonce: '1', feeLimitUnits: '1000000', gasPriceUnits: '100', ceilLedgerSeq: '999', chainId: '987', domainId: '0', operations: [{ kind: 'transfer', destAddress: destination, amountUnits: '100000001' }] };
const activate = { kind: 'account-activate', destAddress: destination, initBalanceUnits: '0' };
const deploy = { kind: 'contract-deploy', contractType: 'javascript', payload: 'function init(input) {}\nfunction main(input) {}', initBalanceUnits: '0', initInput: '' };
const metadata = { kind: 'set-metadata', key: 'description', value: 'Astron', version: '0', deleteFlag: false };
function generated(value = plan) {
  const tx = new protocol.Transaction();
  tx.setSourceAddress(value.sourceAddress);
  tx.setNonce(Number(value.nonce));
  tx.setFeeLimit(Number(value.feeLimitUnits));
  tx.setGasPrice(Number(value.gasPriceUnits));
  tx.setCeilLedgerSeq(Number(value.ceilLedgerSeq));
  tx.setChainId(Number(value.chainId));
  tx.setDomainId(Number(value.domainId));
  tx.setOperationsList(value.operations.map((item) => {
    const op = new protocol.Operation();
    if (item.kind === 'account-activate') {
      const threshold = new protocol.AccountThreshold(); threshold.setTxThreshold(1);
      const privilege = new protocol.AccountPrivilege(); privilege.setMasterWeight(1); privilege.setThresholds(threshold);
      const create = new protocol.OperationCreateAccount(); create.setDestAddress(item.destAddress); create.setPriv(privilege);
      create.setInitBalance(Number(item.initBalanceUnits));
      op.setType(1); op.setCreateAccount(create); return op;
    }
    if (item.kind === 'contract-deploy') {
      const contract = new protocol.Contract();
      contract.setType(item.contractType === 'javascript' ? 0 : 1); contract.setPayload(item.payload);
      const threshold = new protocol.AccountThreshold(); threshold.setTxThreshold(1);
      const privilege = new protocol.AccountPrivilege(); privilege.setMasterWeight(0); privilege.setThresholds(threshold);
      const create = new protocol.OperationCreateAccount(); create.setContract(contract); create.setPriv(privilege);
      create.setInitBalance(Number(item.initBalanceUnits)); create.setInitInput(item.initInput);
      op.setType(1); op.setCreateAccount(create); return op;
    }
    if (item.kind === 'set-metadata') {
      const data = new protocol.OperationSetMetadata(); data.setKey(item.key); data.setValue(item.value);
      data.setVersion(Number(item.version)); data.setDeleteFlag(item.deleteFlag);
      op.setType(4); op.setSetMetadata(data); return op;
    }
    const pay = new protocol.OperationPayCoin();
    pay.setDestAddress(item.destAddress);
    pay.setAmount(Number(item.amountUnits));
    if (item.kind === 'contract-call') pay.setInput(item.input);
    op.setType(7); op.setPayCoin(pay); return op;
  }));
  return tx;
}
const hex = (tx) => Buffer.from(tx.serializeBinary()).toString('hex');

test('safe integer vector agrees byte-for-byte with the published serializer', () => {
  const result = buildTransaction(plan);
  assert.equal(result.blob, hex(generated()));
  assert.deepEqual(inspectTransaction(result.blob, plan), result);
  assert.equal(result.signed, false);
  assert.equal(result.networkChecked, false);
});
for (const algorithm of [encryption.CRYPTO_ED25519, encryption.CRYPTO_SM2]) test(`account activation preserves the supplied BID and fixed privileges, algorithm ${algorithm}`, () => {
  const destAddress = encryption.privateKeyManagerByKey(encryption.getEncPrivateKeyByRaw(Array(32).fill(7), algorithm)).encAddress;
  for (const initBalanceUnits of ['0', '123']) {
    const value = { ...plan, operations: [{ ...activate, destAddress, initBalanceUnits }] };
    const result = buildTransaction(value);
    assert.equal(result.blob, hex(generated(value)));
    assert.deepEqual(inspectTransaction(result.blob, value), result);
    const account = protocol.Transaction.deserializeBinary(Buffer.from(result.blob, 'hex')).getOperationsList()[0].getCreateAccount();
    assert.equal(account.getDestAddress(), destAddress);
    assert.equal(account.getInitBalance(), Number(initBalanceUnits));
    assert.equal(account.getPriv().getMasterWeight(), 1);
    assert.equal(account.getPriv().getThresholds().getTxThreshold(), 1);
    assert.deepEqual(account.getPriv().getSignersList(), []);
    assert.deepEqual(account.getPriv().getThresholds().getTypeThresholdsList(), []);
    assert.equal(account.getContract(), undefined);
    assert.equal(result.signed, false); assert.equal(result.networkChecked, false);
  }
});
test('account activation preserves int64 maximum and mixed operation order', () => {
  const value = { ...plan, operations: [{ ...activate, initBalanceUnits: '9223372036854775807' }, ...plan.operations, deploy, metadata] };
  const result = buildTransaction(value);
  assert.deepEqual(inspectTransaction(result.blob, value).transaction, value);
  assert.ok(result.blob.includes('28ffffffffffffffff7f'), 'activation balance has exact int64 maximum varint');
  assert.throws(() => inspectTransaction(result.blob, { ...value, operations: [...value.operations].reverse() }), (error) => error.code === 'TRANSACTION_MISMATCH');
});
test('activation input requires explicit valid destination and amount and excludes permission or contract fields', () => {
  for (const field of ['destAddress', 'initBalanceUnits']) {
    const missing = { ...activate }; delete missing[field];
    assert.throws(() => buildTransaction({ ...plan, operations: [missing] }), (error) => error.code === 'TRANSACTION_INPUT');
  }
  for (const destAddress of ['', 'not-a-bid', '0x' + '00'.repeat(20)]) assert.throws(() => buildTransaction({ ...plan, operations: [{ ...activate, destAddress }] }), (error) => error.code === 'TRANSACTION_INPUT');
  for (const initBalanceUnits of [1, '-1', '01', '1e8', '9223372036854775808']) assert.throws(() => buildTransaction({ ...plan, operations: [{ ...activate, initBalanceUnits }] }), (error) => error.code === 'TRANSACTION_INPUT');
  for (const field of ['priv', 'masterWeight', 'signers', 'thresholds', 'contract', 'payload', 'initInput', 'destPublicKey', 'rawDestAddress', 'metadatasList', 'sourceAddress']) assert.throws(() => buildTransaction({ ...plan, operations: [{ ...activate, [field]: '' }] }), (error) => error.code === 'TRANSACTION_INPUT');
});
test('inspection binds activation destination, initial balance and operation kind', () => {
  const value = { ...plan, operations: [activate] };
  const blob = buildTransaction(value).blob;
  for (const operation of [{ ...activate, destAddress: source }, { ...activate, initBalanceUnits: '1' }, deploy, plan.operations[0]]) assert.throws(() => inspectTransaction(blob, { ...value, operations: [operation] }), (error) => error.code === 'TRANSACTION_MISMATCH');
});
test('activation rejects altered privileges, embedded contract/data and missing default privileges', () => {
  const value = { ...plan, operations: [activate] };
  const changes = [
    (create) => create.getPriv().setMasterWeight(0), (create) => create.getPriv().setMasterWeight(2),
    (create) => create.getPriv().getThresholds().setTxThreshold(0), (create) => create.getPriv().getThresholds().setTxThreshold(2),
    (create) => { const signer = new protocol.Signer(); signer.setAddress(destination); signer.setWeight(1); create.getPriv().setSignersList([signer]); },
    (create) => { const threshold = new protocol.OperationTypeThreshold(); threshold.setType(7); threshold.setThreshold(1); create.getPriv().getThresholds().setTypeThresholdsList([threshold]); },
    (create) => create.setDestAddress(''), (create) => create.setDestAddress('not-a-bid'),
    (create) => create.setDestPublicKey('synthetic-public-key'), (create) => create.setRawDestAddress(Buffer.from('bytes')),
    (create) => create.setInitInput('{}'), (create) => create.setContract(new protocol.Contract()),
    (create) => { const entry = new protocol.KeyPair(); entry.setKey('extra'); entry.setValue('data'); create.setMetadatasList([entry]); },
    (create) => create.clearPriv(), (create) => create.getPriv().clearThresholds()
  ];
  for (const change of changes) {
    const tx = generated(value); change(tx.getOperationsList()[0].getCreateAccount());
    assert.throws(() => inspectTransaction(hex(tx), value));
  }
});
test('activation and deployment cannot be reinterpreted by changing fixed master weight', () => {
  const activation = generated({ ...plan, operations: [activate] });
  const create = activation.getOperationsList()[0].getCreateAccount();
  create.getPriv().setMasterWeight(0);
  const contract = new protocol.Contract(); contract.setPayload(deploy.payload); create.setContract(contract);
  assert.throws(() => inspectTransaction(hex(activation), { ...plan, operations: [activate] }), (error) => error.code === 'TRANSACTION_UNSUPPORTED');
  const deployment = generated({ ...plan, operations: [deploy] });
  const other = deployment.getOperationsList()[0].getCreateAccount();
  other.clearContract(); other.getPriv().setMasterWeight(1);
  assert.throws(() => inspectTransaction(hex(deployment), { ...plan, operations: [deploy] }), (error) => error.code === 'TRANSACTION_INPUT');
});
for (const suffix of ['a00601', 'a00600', '2800']) test(`activation nested unknown, duplicate and explicit-default fields are rejected (${suffix})`, () => {
  const value = { ...plan, operations: [activate] };
  for (const target of ['create', 'privilege', 'thresholds']) {
    const tx = generated(value);
    const create = tx.getOperationsList()[0].getCreateAccount();
    const nested = target === 'create' ? create : target === 'privilege' ? create.getPriv() : create.getPriv().getThresholds();
    const original = nested.serializeBinaryToWriter;
    nested.serializeBinaryToWriter = function (writer) {
      original.call(this, writer);
      if (suffix === '2800' && target !== 'create') writer.writeInt64(1, 1);
      else writer.writeSerializedMessage(Buffer.from(suffix, 'hex'), 0, suffix.length / 2);
    };
    assert.throws(() => inspectTransaction(hex(tx), value), (error) => error.code === 'TRANSACTION_CANONICAL');
  }
});
for (const contractType of ['javascript', 'evm']) test(`${contractType} deployment agrees with published serializer and fixed contract privileges`, () => {
  const operation = { ...deploy, contractType, payload: contractType === 'evm' ? '6080604052' : deploy.payload, initBalanceUnits: '123', initInput: '{ "name": "Astron" }\r\n' };
  const value = { ...plan, operations: [operation] };
  const result = buildTransaction(value);
  assert.equal(result.blob, hex(generated(value)));
  assert.deepEqual(inspectTransaction(result.blob, value).transaction, value);
  const account = protocol.Transaction.deserializeBinary(Buffer.from(result.blob, 'hex')).getOperationsList()[0].getCreateAccount();
  assert.equal(account.getPriv().getMasterWeight(), 0);
  assert.equal(account.getPriv().getThresholds().getTxThreshold(), 1);
  assert.deepEqual(account.getPriv().getSignersList(), []);
  assert.equal(account.getDestAddress(), '');
});
for (const deleteFlag of [false, true]) test(`metadata deleteFlag=${deleteFlag} agrees with published serializer`, () => {
  const value = { ...plan, operations: [{ ...metadata, value: deleteFlag ? '' : 'Astron\r\n\u661f\u706b', version: '2', deleteFlag }] };
  const result = buildTransaction(value);
  assert.equal(result.blob, hex(generated(value)));
  assert.deepEqual(inspectTransaction(result.blob, value).transaction, value);
});
test('deployment balance and metadata version preserve int64 maximum in a mixed batch', () => {
  const max = '9223372036854775807';
  const value = { ...plan, operations: [...plan.operations, { ...deploy, initBalanceUnits: max }, { ...metadata, version: max }, { kind: 'contract-call', destAddress: destination, amountUnits: '0', input: '0x12345678' }] };
  const result = buildTransaction(value);
  assert.deepEqual(inspectTransaction(result.blob, value).transaction, value);
  assert.ok(result.blob.includes('28ffffffffffffffff7f'), 'deployment balance has exact int64 maximum varint');
  assert.ok(result.blob.includes('18ffffffffffffffff7f'), 'metadata version has exact int64 maximum varint');
});
test('deployment and metadata default fields remain canonical without implicit plan fields', () => {
  const value = { ...plan, chainId: '0', operations: [deploy, metadata] };
  const result = buildTransaction(value);
  assert.equal(result.blob, hex(generated(value)));
  assert.deepEqual(inspectTransaction(result.blob, value).transaction, value);
  for (const [operation, field] of [[deploy, 'initInput'], [deploy, 'initBalanceUnits'], [deploy, 'contractType'], [metadata, 'version'], [metadata, 'deleteFlag'], [metadata, 'value']]) {
    const missing = { ...operation }; delete missing[field];
    assert.throws(() => buildTransaction({ ...plan, operations: [missing] }), (error) => error.code === 'TRANSACTION_INPUT');
  }
});
test('invalid deployment and metadata fields are rejected without normalizing source text', () => {
  const invalid = [
    { ...deploy, contractType: 'system' }, { ...deploy, contractType: 0 }, { ...deploy, payload: ' \r\n' },
    { ...deploy, payload: '\ud800' }, { ...deploy, initInput: '\udfff' }, { ...deploy, initBalanceUnits: '9223372036854775808' },
    { ...deploy, initBalanceUnits: 1 }, { ...deploy, priv: {} }, { ...deploy, destAddress: destination },
    { ...metadata, key: '' }, { ...metadata, key: 'a'.repeat(1025) }, { ...metadata, key: '\u661f'.repeat(342) },
    { ...metadata, value: 'a'.repeat(256001) }, { ...metadata, value: '\u661f'.repeat(85334) },
    { ...metadata, version: -1 }, { ...metadata, version: '01' }, { ...metadata, version: '9223372036854775808' },
    { ...metadata, deleteFlag: 'false' }, { ...metadata, value: '\ud800' }, { ...metadata, sourceAddress: source }
  ];
  for (const operation of invalid) assert.throws(() => buildTransaction({ ...plan, operations: [operation] }), (error) => error.code === 'TRANSACTION_INPUT');
  assert.throws(() => buildTransaction({ ...plan, operations: [{ kind: 'contract-call', destAddress: destination, amountUnits: '0', input: '\ud800' }] }));
  const exact = { ...plan, operations: [{ ...deploy, payload: deploy.payload + '\r\n// e\u0301 \u00e9 \u661f\u706b', initInput: ' {"n":1} ' }, { ...metadata, key: 'a'.repeat(1024), value: 'b'.repeat(256000) }] };
  assert.deepEqual(inspectTransaction(buildTransaction(exact).blob, exact).transaction, exact);
  assert.throws(() => buildTransaction({ ...plan, operations: [{ ...deploy, payload: 'a'.repeat(1048576) }] }), (error) => error.code === 'TRANSACTION_SIZE');
});
test('inspection binds every deployment and metadata field and mixed operation order', () => {
  const value = { ...plan, operations: [deploy, metadata] };
  const blob = buildTransaction(value).blob;
  const changes = [[0, { contractType: 'evm' }], [0, { payload: deploy.payload + ' ' }], [0, { initBalanceUnits: '1' }], [0, { initInput: '{}' }], [1, { key: 'other' }], [1, { value: 'other' }], [1, { version: '1' }], [1, { deleteFlag: true }]];
  for (const [index, change] of changes) {
    const operations = value.operations.map((operation, i) => i === index ? { ...operation, ...change } : operation);
    assert.throws(() => inspectTransaction(blob, { ...value, operations }), (error) => error.code === 'TRANSACTION_MISMATCH');
  }
  assert.throws(() => inspectTransaction(blob, { ...value, operations: [metadata, deploy] }), (error) => error.code === 'TRANSACTION_MISMATCH');
});
test('all int64 fields including nested payment preserve values above 2^53', () => {
  const max = '9223372036854775807';
  const large = { ...plan, nonce: '9007199254740993', feeLimitUnits: max, gasPriceUnits: '9007199254740995', ceilLedgerSeq: max, chainId: '9007199254740997', domainId: '2147483647', operations: [{ kind: 'contract-call', destAddress: destination, amountUnits: max, input: '{"method":"set","value":"9007199254740999"}' }] };
  const built = buildTransaction(large);
  assert.deepEqual(inspectTransaction(built.blob, large).transaction, large);
  assert.ok(built.blob.includes('10ffffffffffffffff7f'), 'nested amount has exact int64 maximum varint');
});
test('zero protocol defaults stay canonical; empty call input is not accepted as a call', () => {
  const value = { ...plan, chainId: '0', operations: [{ ...plan.operations[0], amountUnits: '0' }] };
  const result = buildTransaction(value);
  assert.equal(result.blob, hex(generated(value)));
  assert.deepEqual(inspectTransaction(result.blob, value).transaction, value);
  assert.throws(() => buildTransaction({ ...plan, operations: [{ ...plan.operations[0], kind: 'contract-call', input: '' }] }));
});
for (const field of ['nonce', 'feeLimitUnits', 'gasPriceUnits', 'ceilLedgerSeq', 'chainId', 'domainId']) test(`invalid or lossy ${field} is rejected`, () => {
  for (const value of [9007199254740992, 1n, '01', '1e3', '-1', '9223372036854775808']) assert.throws(() => buildTransaction({ ...plan, [field]: value }), (error) => error.code === 'TRANSACTION_INPUT');
  if (!['chainId', 'domainId'].includes(field)) assert.throws(() => buildTransaction({ ...plan, [field]: '0' }));
});
test('invalid addresses, amount, empty/oversized operation lists and unknown input fields stop', () => {
  assert.throws(() => buildTransaction({ ...plan, domainId: undefined }), { code: 'TRANSACTION_INPUT', message: /domainId/u });
  for (const value of ['', '0x' + '00'.repeat(20), 'not-a-bid']) assert.throws(() => buildTransaction({ ...plan, sourceAddress: value }));
  for (const amountUnits of [1, '-1', '01', '9223372036854775808']) assert.throws(() => buildTransaction({ ...plan, operations: [{ ...plan.operations[0], amountUnits }] }));
  for (const operations of [[], Array(101).fill(plan.operations[0]), [{ ...plan.operations[0], privateKey: 'synthetic' }], [{ kind: 'set-privilege' }]]) assert.throws(() => buildTransaction({ ...plan, operations }));
  assert.throws(() => buildTransaction({ ...plan, metadata: 'unexpected' }));
  assert.throws(() => buildTransaction({ ...plan, domainId: '2147483648' }));
});
for (const field of ['sourceAddress', 'nonce', 'feeLimitUnits', 'gasPriceUnits', 'ceilLedgerSeq', 'chainId', 'domainId', 'operations']) test(`inspection binds expected ${field}`, () => {
  const expected = { ...plan, [field]: field === 'sourceAddress' ? destination : field === 'operations' ? [{ ...plan.operations[0], destAddress: source }] : '2' };
  assert.throws(() => inspectTransaction(buildTransaction(plan).blob, expected), (error) => error.code === 'TRANSACTION_MISMATCH');
});
test('every operation is checked, including destination, amount and call input', () => {
  const value = { ...plan, operations: [...plan.operations, { kind: 'contract-call', destAddress: source, amountUnits: '0', input: '0x12345678' }] };
  const built = buildTransaction(value);
  assert.deepEqual(inspectTransaction(built.blob, value).transaction.operations, value.operations);
  for (const replacement of [{ destAddress: destination }, { amountUnits: '1' }, { input: '0x87654321' }]) assert.throws(() => inspectTransaction(built.blob, { ...value, operations: [value.operations[0], { ...value.operations[1], ...replacement }] }));
  assert.throws(() => inspectTransaction(built.blob, plan));
});
for (const type of [0, 1, 4, 5, 6, 8, 9, 10, 11, 12, 999]) test(`unsupported/permission or missing-payload operation type ${type} cannot enter a batch`, () => {
  const tx = generated();
  const forbidden = new protocol.Operation(); forbidden.setType(type);
  tx.setOperationsList([...tx.getOperationsList(), forbidden]);
  assert.throws(() => inspectTransaction(hex(tx), plan), (error) => error.code === 'TRANSACTION_UNSUPPORTED');
});
test('permission payload cannot hide behind PAY_COIN type', () => {
  const tx = generated();
  tx.getOperationsList()[0].setSetPrivilege(new protocol.OperationSetPrivilege());
  assert.throws(() => inspectTransaction(hex(tx), plan), (error) => error.code === 'TRANSACTION_UNSUPPORTED');
});
test('deployment rejects altered privileges, activation fields and unsupported contract versions', () => {
  const value = { ...plan, operations: [deploy] };
  const changes = [
    (create) => create.getPriv().setMasterWeight(1),
    (create) => create.getPriv().getThresholds().setTxThreshold(0),
    (create) => create.getPriv().getThresholds().setTxThreshold(2),
    (create) => { const signer = new protocol.Signer(); signer.setAddress(destination); signer.setWeight(1); create.getPriv().setSignersList([signer]); },
    (create) => { const threshold = new protocol.OperationTypeThreshold(); threshold.setType(7); threshold.setThreshold(1); create.getPriv().getThresholds().setTypeThresholdsList([threshold]); },
    (create) => create.setDestAddress(destination), (create) => create.setDestPublicKey('synthetic-public-key'),
    (create) => create.setRawDestAddress(Buffer.from('bytes')),
    (create) => { const entry = new protocol.KeyPair(); entry.setKey('extra'); entry.setValue('data'); create.setMetadatasList([entry]); },
    (create) => create.getContract().setType(2), (create) => create.getContract().setVersion(1),
    (create) => create.clearContract(), (create) => create.clearPriv(),
    (create) => create.getPriv().clearThresholds()
  ];
  for (const change of changes) {
    const tx = generated(value); change(tx.getOperationsList()[0].getCreateAccount());
    assert.throws(() => inspectTransaction(hex(tx), value));
  }
});
test('hidden payloads and operation overrides cannot enter activation, deployment or metadata batches', () => {
  for (const supported of [activate, deploy, metadata]) {
    const value = { ...plan, operations: [supported] };
    const changes = [
      (op) => op.setSetPrivilege(new protocol.OperationSetPrivilege()),
      (op) => op.setPayCoin(new protocol.OperationPayCoin()),
      (op) => op.setSourceAddress(destination), (op) => op.setRawSourceAddress(Buffer.from('bytes')),
      (op) => op.setMetadata(Buffer.from('data'))
    ];
    for (const change of changes) { const tx = generated(value); change(tx.getOperationsList()[0]); assert.throws(() => inspectTransaction(hex(tx), value), (error) => error.code === 'TRANSACTION_UNSUPPORTED'); }
    const tx = generated(value); const forbidden = new protocol.Operation(); forbidden.setType(9); forbidden.setSetPrivilege(new protocol.OperationSetPrivilege());
    tx.setOperationsList([...tx.getOperationsList(), forbidden]);
    assert.throws(() => inspectTransaction(hex(tx), value), (error) => error.code === 'TRANSACTION_UNSUPPORTED');
  }
});
test('alternate sources, raw addresses, metadata, conditions and nonce modes stop', () => {
  const changes = [
    (tx) => tx.setExprCondition('true'), (tx) => tx.setMetadata(Buffer.from('data')),
    (tx) => tx.setRawSourceAddress(Buffer.from('bytes')), (tx) => tx.setAddressPrefix('ef'),
    (tx) => tx.setNonceType(1), (tx) => tx.setMaxLedgerSeq(1000),
    (tx) => tx.getOperationsList()[0].setSourceAddress(destination),
    (tx) => tx.getOperationsList()[0].setMetadata(Buffer.from('data')),
    (tx) => tx.getOperationsList()[0].getPayCoin().setRawDestAddress(Buffer.from('bytes'))
  ];
  for (const change of changes) { const tx = generated(); change(tx); assert.throws(() => inspectTransaction(hex(tx), plan)); }
});
test('malformed, unknown, duplicate, explicit-default and reordered fields cannot be discarded', () => {
  const blob = buildTransaction(plan).blob;
  for (const value of ['0x' + blob, 'f', '', blob.slice(0, -2), blob + 'a00601', blob + '1001', blob + '6000']) assert.throws(() => inspectTransaction(value, plan));
  const reordered = '1001' + blob.replace('1001', '');
  assert.throws(() => inspectTransaction(reordered, plan), (error) => error.code === 'TRANSACTION_CANONICAL');
  const writer = new protobuf.BinaryWriter();
  writer.writeString(1, source); writer.writeInt64(2, 1);
  writer.writeBytes(4, Buffer.from('0807a00601', 'hex'));
  writer.writeInt64(6, 1000000); writer.writeInt64(7, 100); writer.writeInt64(8, 999); writer.writeInt64(9, 987);
  assert.throws(() => inspectTransaction(Buffer.from(writer.getResultBuffer()).toString('hex'), plan));
});
test('negative signed protocol values are rejected, not reinterpreted as unsigned', () => {
  const tx = generated(); tx.setNonce(-1);
  assert.throws(() => inspectTransaction(hex(tx), plan));
  const other = generated(); other.getOperationsList()[0].getPayCoin().setAmount(-1);
  assert.throws(() => inspectTransaction(hex(other), plan));
  const deployment = generated({ ...plan, operations: [deploy] }); deployment.getOperationsList()[0].getCreateAccount().setInitBalance(-1);
  assert.throws(() => inspectTransaction(hex(deployment), { ...plan, operations: [deploy] }));
  const data = generated({ ...plan, operations: [metadata] }); data.getOperationsList()[0].getSetMetadata().setVersion(-1);
  assert.throws(() => inspectTransaction(hex(data), { ...plan, operations: [metadata] }));
  const activation = generated({ ...plan, operations: [activate] }); activation.getOperationsList()[0].getCreateAccount().setInitBalance(-1);
  assert.throws(() => inspectTransaction(hex(activation), { ...plan, operations: [activate] }));
});
test('unknown fields inside otherwise valid nested operation/payment bytes stop', () => {
  const original = generated();
  for (const target of ['operation', 'payment']) {
    const pay = Buffer.from(original.getOperationsList()[0].getPayCoin().serializeBinary());
    const operation = new protobuf.BinaryWriter();
    operation.writeEnum(1, 7);
    operation.writeBytes(10, target === 'payment' ? Buffer.concat([pay, Buffer.from('a00601', 'hex')]) : pay);
    const op = Buffer.from(operation.getResultBuffer());
    const writer = new protobuf.BinaryWriter();
    writer.writeString(1, source); writer.writeInt64(2, 1);
    writer.writeBytes(4, target === 'operation' ? Buffer.concat([op, Buffer.from('a00601', 'hex')]) : op);
    writer.writeInt64(6, 1000000); writer.writeInt64(7, 100); writer.writeInt64(8, 999); writer.writeInt64(9, 987);
    assert.throws(() => inspectTransaction(Buffer.from(writer.getResultBuffer()).toString('hex'), plan), (error) => error.code === 'TRANSACTION_CANONICAL');
  }
});
for (const suffix of ['a00601', 'a00600']) test(`unknown nested deployment and metadata fields cannot be discarded (${suffix})`, () => {
  const append = (bytes) => Buffer.concat([bytes, Buffer.from(suffix, 'hex')]);
  for (const target of ['create', 'contract', 'privilege', 'thresholds', 'metadata']) {
    const isMetadata = target === 'metadata';
    const value = { ...plan, operations: [isMetadata ? metadata : deploy] };
    const original = generated(value).getOperationsList()[0];
    let payload;
    if (isMetadata) payload = append(Buffer.from(original.getSetMetadata().serializeBinary()));
    else {
      const create = original.getCreateAccount();
      const threshold = Buffer.from(create.getPriv().getThresholds().serializeBinary());
      const privWriter = new protobuf.BinaryWriter(); privWriter.writeBytes(3, target === 'thresholds' ? append(threshold) : threshold);
      const privilege = Buffer.from(privWriter.getResultBuffer());
      const contract = Buffer.from(create.getContract().serializeBinary());
      const writer = new protobuf.BinaryWriter();
      writer.writeBytes(2, target === 'contract' ? append(contract) : contract);
      writer.writeBytes(3, target === 'privilege' ? append(privilege) : privilege);
      payload = Buffer.from(writer.getResultBuffer());
      if (target === 'create') payload = append(payload);
    }
    const operation = new protobuf.BinaryWriter(); operation.writeEnum(1, isMetadata ? 4 : 1); operation.writeBytes(isMetadata ? 7 : 4, payload);
    const writer = new protobuf.BinaryWriter();
    writer.writeString(1, source); writer.writeInt64(2, 1); writer.writeBytes(4, operation.getResultBuffer());
    writer.writeInt64(6, 1000000); writer.writeInt64(7, 100); writer.writeInt64(8, 999); writer.writeInt64(9, 987);
    assert.throws(() => inspectTransaction(Buffer.from(writer.getResultBuffer()).toString('hex'), value), (error) => error.code === 'TRANSACTION_CANONICAL');
  }
});
test('duplicate known fields and explicit defaults inside deployment and metadata are rejected', () => {
  for (const target of ['create', 'contract', 'privilege', 'thresholds', 'metadata']) {
    const value = { ...plan, operations: [target === 'metadata' ? metadata : deploy] };
    const tx = generated(value);
    const op = tx.getOperationsList()[0];
    const create = op.getCreateAccount();
    const nested = target === 'metadata' ? op.getSetMetadata() : target === 'create' ? create : target === 'contract' ? create.getContract() : target === 'privilege' ? create.getPriv() : create.getPriv().getThresholds();
    const original = nested.serializeBinaryToWriter;
    nested.serializeBinaryToWriter = function (writer) {
      original.call(this, writer);
      if (target === 'contract') writer.writeString(2, deploy.payload);
      else if (target === 'metadata') writer.writeString(1, metadata.key);
      else writer.writeInt64(target === 'create' ? 5 : 1, target === 'thresholds' ? 1 : 0);
    };
    assert.throws(() => inspectTransaction(hex(tx), value), (error) => error.code === 'TRANSACTION_CANONICAL');
  }
});
test('offline CLI uses JSON strings for integers and can run with network entrypoints blocked', () => {
  const value = { ...plan, operations: [activate, ...plan.operations, deploy, metadata] };
  const guard = `import {createRequire} from 'node:module'; const require=createRequire(import.meta.url); const block=()=>{throw new Error('NETWORK_FORBIDDEN');}; globalThis.fetch=block; for(const name of ['http','https','net','tls','dns']) {const mod=require('node:'+name); for(const key of ['request','get','connect','createConnection','lookup','resolve']) if(typeof mod[key]==='function') mod[key]=block;} require('node:net').Socket.prototype.connect=block; const {main}=await import('./dist/cli.js'); console.log(JSON.stringify(await main(process.argv.slice(1))));`;
  const built = spawnSync(process.execPath, ['--input-type=module', '--eval', guard, 'offline', 'tx-build', '--input', '-'], { cwd: new URL('../', import.meta.url), input: JSON.stringify(value), encoding: 'utf8' });
  assert.equal(built.status, 0, built.stderr);
  const result = JSON.parse(built.stdout);
  assert.equal(result.status, 'ok'); assert.equal(result.data.blob, buildTransaction(value).blob);
  const { chainId, ...input } = value;
  const automatic = spawnSync(process.execPath, ['--input-type=module', '--eval', guard, 'offline', 'tx-build', '--input', '-'], { cwd: new URL('../', import.meta.url), input: JSON.stringify(input), encoding: 'utf8' });
  assert.equal(automatic.status, 0, automatic.stderr);
  const defaulted = JSON.parse(automatic.stdout).data;
  assert.equal(defaulted.transaction.chainId, '0');
  assert.equal(defaulted.blob, buildTransaction({ ...input, chainId: '0' }).blob);
  assert.throws(() => inspectTransaction(defaulted.blob, input), { code: 'TRANSACTION_INPUT' });
  const inspected = spawnSync(process.execPath, ['--input-type=module', '--eval', guard, 'offline', 'tx-inspect', '--input', '-'], { cwd: new URL('../', import.meta.url), input: JSON.stringify({ blob: result.data.blob, expected: value }), encoding: 'utf8' });
  assert.equal(inspected.status, 0, inspected.stderr);
  assert.deepEqual(JSON.parse(inspected.stdout).data.transaction, value);
});
