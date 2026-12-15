import { createHash } from 'node:crypto';
import { open } from 'node:fs/promises';
import encryption from '@caict-bif/bif-encryption';
import { assert, text } from './core.js';

export async function hashFile(path: string): Promise<{ algorithm: string; hash: string; bytes: string }> {
  const file = await open(path, 'r');
  try {
    const before = await file.stat({ bigint: true });
    assert(before.isFile(), 'FILE', 'Expected a regular file.');
    const hash = createHash('sha256');
    const buffer = Buffer.alloc(65536);
    let bytes = 0n;
    for (;;) {
      const { bytesRead } = await file.read(buffer);
      if (bytesRead === 0) break;
      hash.update(buffer.subarray(0, bytesRead)); bytes += BigInt(bytesRead);
    }
    const after = await file.stat({ bigint: true });
    assert(before.dev === after.dev && before.ino === after.ino && before.size === after.size && before.mtimeNs === after.mtimeNs && before.ctimeNs === after.ctimeNs && bytes === after.size, 'FILE_CHANGED', 'File changed while hashing. Read and confirm the file again.');
    return { algorithm: 'sha256', hash: hash.digest('hex'), bytes: bytes.toString() };
  } finally { await file.close(); }
}

export function publicIdentity(publicKey: string): { publicKey: string; address: string; rawPublicKey: string } {
  assert(encryption.isPublicKey(publicKey), 'PUBLIC_KEY', 'Invalid Astron encoded public key.');
  return { publicKey, address: encryption.publicToAddress(publicKey), rawPublicKey: encryption.encToRawPublicKey(publicKey).rawPublicKey };
}

export function validateAddress(address: string): boolean { return encryption.isAddress(text(address, 'address')); }

export function verifySignature(messageHex: string, signature: string, publicKey: string): boolean {
  assert(/^(?:[a-fA-F0-9]{2})*$/.test(messageHex), 'ENCODING', 'Message must be complete hexadecimal bytes.');
  assert(/^(?:[a-fA-F0-9]{2})+$/.test(signature), 'ENCODING', 'Signature must be complete hexadecimal bytes.');
  publicIdentity(publicKey);
  return encryption.verify(messageHex, signature, publicKey);
}

export function encoding(value: string, from: string, to: string): string {
  const formats = ['utf8', 'hex', 'base64'] as const;
  assert(formats.includes(from as typeof formats[number]) && formats.includes(to as typeof formats[number]), 'ENCODING', 'Supported formats: utf8, hex, base64.');
  if (from === 'hex') assert(/^(?:[a-fA-F0-9]{2})*$/.test(value), 'ENCODING', 'Invalid hexadecimal bytes.');
  if (from === 'base64') assert(/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value), 'ENCODING', 'Invalid canonical base64.');
  const bytes = Buffer.from(value, from as BufferEncoding);
  if (to === 'utf8') return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  return bytes.toString(to as BufferEncoding);
}
