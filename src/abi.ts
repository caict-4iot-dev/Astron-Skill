import { createRequire } from 'node:module';
import { assert, text } from './core.js';
import { validateAddress } from './offline.js';

const require = createRequire(import.meta.url);
const abi = require('@bifproject/ethereumjs-abi') as {
  rawEncode(types: string[], values: unknown[]): Buffer;
  rawDecode(types: string[], data: Buffer): unknown[];
  methodID(name: string, types: string[]): Buffer;
  eventID(name: string, types: string[]): Buffer;
};

function types(value: unknown): string[] {
  assert(Array.isArray(value) && value.length <= 128, 'ABI_TYPE', 'Provide at most 128 ABI types.');
  return value.map((item) => {
    let type = text(item, 'type');
    const suffix = /\[(?:[1-9]\d{0,3})?\]$/u.exec(type)?.[0] ?? '';
    if (suffix) {
      type = type.slice(0, -suffix.length);
      assert(type !== 'string' && type !== 'bytes' && Number(suffix.slice(1, -1)) <= 1024, 'ABI_TYPE', 'Expected a one-dimensional array of static elements, maximum 1024.');
    }
    if (type === 'uint' || type === 'int') type += '256';
    const integer = /^(u?int)(\d+)$/u.exec(type);
    const bytes = /^bytes(\d+)$/u.exec(type);
    assert(['address', 'bool', 'string', 'bytes'].includes(type) || !!(integer && Number(integer[2]) >= 8 && Number(integer[2]) <= 256 && Number(integer[2]) % 8 === 0 && `${integer[1]}${Number(integer[2])}` === type) || !!(bytes && Number(bytes[1]) >= 1 && Number(bytes[1]) <= 32 && `bytes${Number(bytes[1])}` === type), 'ABI_TYPE', 'Unsupported ABI type. Only scalar address, bool, string, bytes, bytes1..32 and int/uint8..256 are supported.');
    return type + suffix;
  });
}

function hex(value: unknown): Buffer {
  assert(typeof value === 'string' && /^0x(?:[a-fA-F0-9]{2})*$/u.test(value) && value.length <= 2097154, 'ABI_HEX', 'Expected 0x-prefixed complete hexadecimal bytes, at most 1 MiB.');
  return Buffer.from(value.slice(2), 'hex');
}

function argument(type: string, value: unknown): unknown {
  if (type.endsWith(']')) {
    const base = type.split('[')[0]!;
    assert(Array.isArray(value) && value.length <= 1024 && (type.endsWith('[]') || type === `${base}[${value.length}]`), 'ABI_VALUE', 'Invalid ABI array length.');
    return value.map((item) => argument(base, item));
  }
  if (type === 'address') {
    assert(typeof value === 'string' && ((/^did:bid:ef/u.test(value) && validateAddress(value)) || /^0x6566[a-fA-F0-9]{44}$/u.test(value)), 'ABI_ADDRESS', 'This ABI adapter supports ED25519 did:bid:ef addresses or their 24-byte 0x6566 form only, not Ethereum addresses or SM2 addresses.');
    return value;
  }
  if (type === 'bool') { assert(typeof value === 'boolean', 'ABI_VALUE', 'bool requires a JSON boolean.'); return value; }
  if (type === 'string') { assert(typeof value === 'string' && Buffer.byteLength(value) <= 1048576, 'ABI_VALUE', 'string requires UTF-8 text, at most 1 MiB.'); return value; }
  if (type.startsWith('bytes')) {
    const bytes = hex(value);
    assert(type === 'bytes' || bytes.length === Number(type.slice(5)), 'ABI_VALUE', 'Fixed bytes require exactly the declared byte length.');
    return bytes;
  }
  assert(typeof value === 'string' && /^(?:0|-?[1-9]\d*)$/u.test(value) && value.length <= 79, 'ABI_VALUE', 'ABI integers require canonical decimal strings, never JSON numbers.');
  const integer = BigInt(value);
  const signed = type.startsWith('int');
  const bits = BigInt(type.slice(signed ? 3 : 4));
  assert(integer >= (signed ? -(1n << (bits - 1n)) : 0n) && integer < (1n << (signed ? bits - 1n : bits)), 'ABI_VALUE', 'ABI integer exceeds its signed or unsigned width.');
  return value;
}

export function encodeAbi(typeInput: unknown, values: unknown): { types: string[]; data: string } {
  const schema = types(typeInput);
  assert(Array.isArray(values) && values.length === schema.length, 'ABI_VALUE', 'ABI values must match the type count.');
  const data = abi.rawEncode(schema, schema.map((type, index) => argument(type, values[index])));
  assert(data.length <= 1048576, 'ABI_SIZE', 'Encoded ABI exceeds 1 MiB.');
  return { types: schema, data: `0x${data.toString('hex')}` };
}

export function decodeAbi(typeInput: unknown, data: unknown): { types: string[]; values: unknown[]; addressFormat: string } {
  const schema = types(typeInput);
  const bytes = hex(data);
  assert(bytes.length % 32 === 0 && bytes.length >= schema.length * 32, 'ABI_DATA', 'ABI data must contain complete 32-byte words and enough head words.');
  // Bound array loops before passing untrusted offsets and counts to the SDK.
  let head = 0;
  let tail = schema.reduce((size, type) => size + 32 * Number(/\[(\d+)\]$/u.exec(type)?.[1] ?? 1), 0);
  assert(tail <= bytes.length, 'ABI_DATA', 'Truncated ABI head.');
  for (const type of schema) {
    if (type.endsWith('[]') || type === 'string' || type === 'bytes') {
      assert(bytes.subarray(head, head + 32).equals(word(tail)) && tail + 32 <= bytes.length, 'ABI_DATA', 'Invalid ABI offset.');
      const length = BigInt(`0x${bytes.subarray(tail, tail + 32).toString('hex')}`);
      assert(length <= (type.endsWith('[]') ? 1024n : 1048576n), 'ABI_DATA', 'Invalid ABI length.');
      tail += 32 + (type.endsWith('[]') ? Number(length) * 32 : Math.ceil(Number(length) / 32) * 32);
    }
    head += 32 * Number(/\[(\d+)\]$/u.exec(type)?.[1] ?? 1);
  }
  assert(tail === bytes.length, 'ABI_DATA', 'Invalid ABI payload length.');
  function format(type: string, value: unknown): unknown {
    if (Array.isArray(value)) return value.map((item) => format(type.split('[')[0]!, item));
    if (type === 'address') return `0x${String(value)}`;
    if (type.startsWith('bytes')) return `0x${(value as Buffer).toString('hex')}`;
    if (type === 'bool' || type === 'string') return value;
    return (value as { toString(radix: number): string }).toString(10);
  }
  const values = abi.rawDecode(schema, bytes).map((value, index) => format(schema[index]!, value));
  // The upstream decoder is permissive; reject noncanonical padding, offsets and tails.
  assert(encodeAbi(schema, values).data === `0x${bytes.toString('hex')}`, 'ABI_DATA', 'Noncanonical, unsupported or malformed ABI data.');
  return { types: schema, values, addressFormat: '24-byte hex; no inferred BID or identity' };
}

function word(value: number): Buffer {
  const bytes = Buffer.alloc(32);
  bytes.writeUInt32BE(value, 28);
  return bytes;
}

export function decodeEvent(name: string, typeInput: unknown, indexed: unknown, topics: unknown, data: unknown) {
  const schema = types(typeInput);
  const { signature, topic } = abiIds(name, schema);
  assert(Array.isArray(indexed) && indexed.length === schema.length && indexed.every((flag) => typeof flag === 'boolean'), 'ABI_EVENT', 'Provide one indexed boolean per argument.');
  assert(Array.isArray(topics) && topics.length <= 4 && topics.length === 1 + indexed.filter(Boolean).length && topics.every((t) => typeof t === 'string' && /^0x[0-9a-fA-F]{64}$/u.test(t)) && topics[0].toLowerCase() === topic, 'ABI_EVENT', 'Expected a non-anonymous event with matching signature and indexed topics.');
  const plain = decodeAbi(schema.filter((_, i) => !indexed[i]), data).values;
  let nextTopic = 1;
  let nextValue = 0;
  const values = schema.map((type, i) => {
    if (!indexed[i]) return plain[nextValue++];
    const raw = topics[nextTopic++];
    return type.endsWith(']') || type === 'string' || type === 'bytes' ? { indexedHash: raw } : decodeAbi([type], raw).values[0];
  });
  return { signature, values };
}

export function abiIds(name: string, typeInput: unknown): { signature: string; selector: string; topic: string } {
  assert(/^[A-Za-z_][A-Za-z0-9_]*$/u.test(name), 'ABI_NAME', 'Expected a Solidity function or event identifier.');
  const schema = types(typeInput);
  return { signature: `${name}(${schema.join(',')})`, selector: `0x${abi.methodID(name, schema).toString('hex')}`, topic: `0x${abi.eventID(name, schema).toString('hex')}` };
}
