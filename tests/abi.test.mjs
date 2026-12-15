import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { buildTransaction, inspectTransaction } from '../dist/transactions.js';
import encryption from '@caict-bif/bif-encryption';
import { abiIds, decodeAbi, decodeEvent, encodeAbi } from '../dist/abi.js';
import { compileSolidity } from '../dist/contracts.js';
import { json } from '../dist/core.js';
import { main } from '../dist/cli.js';

test('canonical selector and event topic match published ABI vectors', () => {
  const ids = abiIds('transfer', ['address', 'uint']);
  assert.equal(ids.signature, 'transfer(address,uint256)');
  assert.equal(ids.selector, '0xa9059cbb');
  assert.equal(abiIds('Transfer', ['address', 'address', 'uint256']).topic, '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef');
  assert.throws(() => abiIds('x(uint)', []));
});
test('uint256 max has fixed all-ff word and never becomes a Number', () => {
  const max = ((1n << 256n) - 1n).toString();
  assert.equal(encodeAbi(['uint256'], [max]).data, `0x${'ff'.repeat(32)}`);
  assert.deepEqual(decodeAbi(['uint256'], `0x${'ff'.repeat(32)}`).values, [max]);
});
test('signed integers, booleans, UTF-8, dynamic bytes and fixed bytes round-trip', () => {
  const types = ['int8', 'int256', 'bool', 'string', 'bytes', 'bytes3'];
  const values = ['-128', (-(1n << 255n)).toString(), true, 'Astron 国际', '0x00ff', '0x010203'];
  assert.deepEqual(decodeAbi(types, encodeAbi(types, values).data).values, values);
  assert.deepEqual(decodeAbi([], '0x').values, []);
});
test('ED25519 BID encodes 24 bytes; decode reports raw address without identity inference', () => {
  const key = encryption.privateKeyManagerByKey(encryption.getEncPrivateKeyByRaw(Array(32).fill(4), encryption.CRYPTO_ED25519));
  const encoded = encodeAbi(['address'], [key.encAddress]);
  assert.equal(encoded.data.length, 66);
  assert.ok(encoded.data.startsWith(`0x${'00'.repeat(8)}6566`));
  const [raw] = decodeAbi(['address'], encoded.data).values;
  assert.equal(raw.length, 50);
  assert.equal(encodeAbi(['address'], [raw]).data, encoded.data);
  const sm2 = encryption.privateKeyManagerByKey(encryption.getEncPrivateKeyByRaw(Array(32).fill(4), encryption.CRYPTO_SM2));
  assert.throws(() => encodeAbi(['address'], [sm2.encAddress]));
  assert.throws(() => encodeAbi(['address'], [`0x${'01'.repeat(20)}`]));
});
for (const [type, value] of [['uint8', '-1'], ['uint8', '256'], ['int8', '128'], ['int8', '-129'], ['uint256', 123], ['bool', 'false'], ['bytes2', '0x01'], ['bytes2', '0x010203'], ['string', 123], ['uint256', '01']]) test(`reject invalid ${type} argument ${value}`, () => {
  assert.throws(() => encodeAbi([type], [value]));
});
test('static elements in fixed and variable arrays respect ABI offsets and bounds', () => {
  const types = ['uint[2]', 'int8[]', 'string', 'bytes2[]', 'bool[]'];
  const values = [['1','2'], ['-1','3'], 'Astron', ['0xabcd'], []];
  const { data } = encodeAbi(types, values);
  assert.equal(BigInt('0x' + data.slice(130,194)), 192n);
  assert.deepEqual(decodeAbi(types, data).values, values);
  assert.throws(() => encodeAbi(['uint[2]'], [['1']]));
  assert.throws(() => decodeAbi(['uint[]'], '0x' + '20'.padStart(64,'0') + 'f'.repeat(64)), { code: 'ABI_DATA' });
});
test('nonanonymous event signature, indexed hash and plain arguments', () => {
  const types = ['uint', 'bool', 'string'];
  const { topic } = abiIds('Changed', types);
  const hash = '0x' + 'ab'.repeat(32);
  const topics = [topic, encodeAbi(['uint'], ['9']).data, hash];
  const args = [types, [true,false,true], topics, encodeAbi(['bool'], [true]).data];
  assert.deepEqual(decodeEvent('Changed', ...args).values, ['9', true, { indexedHash: hash }]);
  assert.throws(() => decodeEvent('Other', ...args));
  topics.pop();
  assert.throws(() => decodeEvent('Changed', ...args));
});
for (const type of ['uint7', 'uint264', 'int0', 'uint08', 'bytes0', 'bytes33', 'tuple', '(uint256)', 'bytes[]', 'string[2]', 'uint[][]', 'bool[0]', 'uint[1025]', 'fixed']) test(`unsupported type ${type} stops explicitly`, () => {
  assert.throws(() => encodeAbi([type], ['0']));
  assert.throws(() => abiIds('x', [type]));
});
test('noncanonical bool/padding, truncated words and appended tails are rejected', () => {
  assert.throws(() => decodeAbi(['bool'], `0x${'00'.repeat(31)}02`));
  assert.throws(() => decodeAbi(['bytes1'], `0x01${'00'.repeat(30)}01`));
  assert.throws(() => decodeAbi(['uint256'], '0x01'));
  assert.throws(() => decodeAbi(['uint256'], `0x${'00'.repeat(64)}`));
  assert.throws(() => decodeAbi(['string'], `0x${'ff'.repeat(32)}`));
});
test('compiler method identifier agrees with ABI tool including Astron address', () => {
  const result = compileSolidity(json.parse(JSON.stringify({ language: 'Solidity', sources: { 'C.sol': { content: 'pragma solidity ^0.8.20; contract C { function transfer(address a, uint256 b) public pure returns (uint256) { return uint192(a) + b; } }' } }, settings: { optimizer: { enabled: true, runs: 200 }, outputSelection: { '*': { '*': ['evm.methodIdentifiers'] } } } })));
  assert.equal(result.compiled, true, JSON.stringify(result.output.errors));
  assert.equal(result.output.contracts['C.sol'].C.evm.methodIdentifiers['transfer(address,uint256)'], abiIds('transfer', ['address', 'uint256']).selector.slice(2));
});
test('documented Counter compiles, builds checked deployment and call, and decodes a synthetic log', async () => {
  const page = await readFile(new URL('../references/contracts.md', import.meta.url), 'utf8');
  const content = page.split('```solidity')[1].split('```')[0].trim();
  const result = compileSolidity({ language: 'Solidity', sources: { 'Counter.sol': { content } }, settings: { outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object', 'evm.methodIdentifiers'] } } } });
  assert.equal(result.compiled, true);
  const { evm, abi } = result.output.contracts['Counter.sol'].Counter;
  assert.match(evm.bytecode.object, /^[0-9a-f]+$/u);
  const cli = (command, value) => {
    const run = spawnSync(process.execPath, ['scripts/astron.mjs', 'offline', command, '--input', '-'], { cwd: new URL('../', import.meta.url), input: JSON.stringify(value), encoding: 'utf8' });
    assert.equal(run.status, 0, run.stdout);
    return JSON.parse(run.stdout).data;
  };
  const call = cli('abi-call', { name: 'set', types: ['uint'], values: ['42'] });
  const word = '2a'.padStart(64, '0');
  assert.equal(call.data, `0x${evm.methodIdentifiers['set(uint256)']}${word}`);
  assert.equal(cli('abi-call', { name: 'get', types: [], values: [] }).data, `0x${evm.methodIdentifiers['get()']}`);
  const address = (n) => encryption.privateKeyManagerByKey(encryption.getEncPrivateKeyByRaw(Array(32).fill(n), encryption.CRYPTO_ED25519)).encAddress;
  for (const op of [
    { kind: 'contract-deploy', contractType: 'evm', payload: evm.bytecode.object, initInput: '', initBalanceUnits: '0' },
    { kind: 'contract-call', destAddress: address(2), amountUnits: '0', input: call.data }
  ]) {
    const tx = { sourceAddress: address(1), chainId: '0', domainId: '0', nonce: '1', gasPriceUnits: '1', feeLimitUnits: '1000000', ceilLedgerSeq: '123', operations: [op] };
    const built = buildTransaction(tx);
    inspectTransaction(built.blob, tx);
  }
  const { name, inputs } = abi.find((item) => item.type === 'event');
  const types = inputs.map((item) => item.type);
  const log = cli('abi-event', { name, types, indexed: inputs.map((item) => item.indexed), topics: [abiIds(name, types).topic], data: `0x${word}` });
  assert.deepEqual(log.values, ['42']);
});

test('ABI CLI reads nonsecret input and never requests a node', async () => {
  assert.ok((await main(['--help'])).data.commands.offline.some((value) => value.startsWith('abi-encode')));
  const value = { types: ['uint256', 'string'], values: ['9007199254740993', 'Astron'] };
  const run = (command, input) => spawnSync(process.execPath, ['scripts/astron.mjs', 'offline', command, '--input', '-'], { cwd: new URL('../', import.meta.url), input: JSON.stringify(input), encoding: 'utf8' });
  const encoded = run('abi-encode', value);
  assert.equal(encoded.status, 0, encoded.stderr);
  const decoded = run('abi-decode', { types: value.types, data: JSON.parse(encoded.stdout).data.data });
  assert.equal(decoded.status, 0, decoded.stderr);
  assert.deepEqual(JSON.parse(decoded.stdout).data.values, value.values);
});
