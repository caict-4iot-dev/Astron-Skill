import JSONbig from 'json-bigint';

export const json = JSONbig({ useNativeBigInt: true, alwaysParseAsBig: true, protoAction: 'error', constructorAction: 'error' });
export type Status = 'ok' | 'needs_input' | 'needs_confirmation' | 'pending' | 'indeterminate' | 'failed' | 'cancelled';
export type Result = { status: Status; data?: unknown; warnings?: string[]; nextAction?: string; operationId?: string; error?: { code: string; message: string } };

export class ToolError extends Error {
  constructor(readonly code: string, message: string, readonly status: Status = 'failed') { super(message); }
}

export function assert(condition: unknown, code: string, message: string): asserts condition {
  if (!condition) throw new ToolError(code, message);
}

export function object(value: unknown): Record<string, unknown> {
  assert(value !== null && typeof value === 'object' && !Array.isArray(value), 'SHAPE', 'Expected an object.');
  return value as Record<string, unknown>;
}

export function text(value: unknown, name: string): string {
  assert(typeof value === 'string' && value.trim().length > 0, 'INPUT', `${name} must be a nonempty string.`);
  return value;
}

export function uint(value: unknown, name = 'value'): bigint {
  assert(typeof value === 'bigint' || typeof value === 'string' || (typeof value === 'number' && Number.isSafeInteger(value)), 'INTEGER', `${name} must be a lossless integer.`);
  const digits = String(value);
  assert(/^(0|[1-9][0-9]*)$/.test(digits), 'INTEGER', `${name} must be an unsigned decimal integer.`);
  return BigInt(digits);
}

export function units(value: string): bigint {
  assert(/^(0|[1-9][0-9]*)(\.[0-9]{1,8})?$/.test(value), 'AMOUNT', 'Amount must have at most eight decimal places; exponent notation is not accepted.');
  const [whole = '0', fraction = ''] = value.split('.');
  return BigInt(whole) * 100000000n + BigInt(fraction.padEnd(8, '0'));
}

export function displayUnits(value: unknown): string {
  const amount = uint(value, 'balance');
  const fraction = (amount % 100000000n).toString().padStart(8, '0').replace(/0+$/, '');
  return `${amount / 100000000n}${fraction ? `.${fraction}` : ''}`;
}

export function stringify(value: unknown): string {
  return JSON.stringify(value, (_key, item: unknown) => typeof item === 'bigint' ? item.toString() : item);
}

export function failure(error: unknown): Result {
  if (error instanceof ToolError) return { status: error.status, error: { code: error.code, message: error.message } };
  // Third-party errors may contain URLs, API credentials or business content.
  return { status: 'failed', error: { code: 'INTERNAL', message: 'Operation failed. No raw exception was emitted; check input, dependency compatibility and local permissions.' } };
}
