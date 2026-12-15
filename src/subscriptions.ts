import { z } from 'zod';
import { BOP_CHAIN_ID, configSchema, type Config } from './config.js';
import { assert, json, object, stringify, uint, type Result } from './core.js';
import { validateAddress } from './offline.js';

const bid = z.string().refine(validateAddress, 'Expected a valid Astron BID.');
const typeNumber = (value: unknown) => typeof value === 'bigint' && value >= 1n && value <= 4n ? Number(value) : value;
const request = z.union([
  z.object({ type: z.preprocess(typeNumber, z.literal(1)) }).strict(),
  z.object({ type: z.preprocess(typeNumber, z.union([z.literal(2), z.literal(3), z.literal(4)])), message: z.array(bid).min(1).max(100) }).strict()
]);
const limitInteger = z.union([z.number(), z.bigint(), z.string().regex(/^[0-9]+$/u)]).transform(Number).pipe(z.number().int());
const collection = z.object({ requests: z.array(z.unknown()), durationMs: limitInteger.pipe(z.number().min(1).max(60000)), maxEvents: limitInteger.pipe(z.number().min(1).max(100)) }).strict();
type Socket = Pick<WebSocket, 'addEventListener' | 'removeEventListener' | 'send' | 'close'>;
export type SubscriptionEvent = { type: 1 | 2 | 3 | 4; message: Record<string, unknown> };

export function subscriptionRequests(value: unknown) {
  const parsed = z.array(request).min(1).max(4).safeParse(value);
  assert(parsed.success, 'SUBSCRIPTION_INPUT', 'Use type 1 without message, or type 2/3/4 with 1-100 valid BIDs. Unknown fields are not accepted.');
  assert(new Set(parsed.data.map((item) => item.type)).size === parsed.data.length, 'SUBSCRIPTION_INPUT', 'Each subscription type may appear once; a new address list replaces the old list on the server.');
  return parsed.data;
}

export class BopSubscriptions {
  private readonly config: Config;

  constructor(config: Config, private readonly connect: (url: string) => Socket = (url) => new WebSocket(url)) {
    const parsed = configSchema.safeParse(config);
    assert(parsed.success && parsed.data.bop?.subscriptionUrl, 'CONFIG', 'An explicitly configured international WSS subscription URL without credentials, query or fragment is required.');
    this.config = parsed.data;
  }

  async collect(value: unknown): Promise<Result> {
    const parsed = collection.safeParse(value);
    assert(parsed.success, 'SUBSCRIPTION_INPUT', 'Use requests, durationMs (1-60000) and maxEvents (1-100) only.');
    const { durationMs, maxEvents } = parsed.data;
    const requests = subscriptionRequests(parsed.data.requests);
    const controller = new AbortController();
    const events: SubscriptionEvent[] = [];
    let bytes = 0;
    let stopReason: 'duration' | 'max-events' | 'byte-limit' | undefined;
    const timer = setTimeout(() => { stopReason = 'duration'; controller.abort(); }, durationMs);
    try {
      const result = await this.watch(requests, (event) => {
        bytes += Buffer.byteLength(stringify(event), 'utf8');
        if (bytes > 1048576) { stopReason = 'byte-limit'; controller.abort(); return; }
        events.push(event);
        if (events.length >= maxEvents) { stopReason = 'max-events'; controller.abort(); }
      }, controller.signal);
      return {
        ...result,
        status: result.status === 'cancelled' && stopReason ? 'ok' : result.status,
        data: { events, stopReason: stopReason ?? 'connection-stopped', complete: false, finalStateVerified: false },
        warnings: ['Bounded subscription sample only, not a complete ledger or final transaction verification. No reconnect was attempted. Live WSS authentication and platform compatibility are unverified.']
      };
    } finally { clearTimeout(timer); controller.abort(); }
  }

  // The caller owns cancellation and must not treat pushed events as reconciled final transaction state.
  async watch(value: unknown, receive: (event: SubscriptionEvent) => void, signal: AbortSignal): Promise<Result> {
    const requests = subscriptionRequests(value);
    let events = 0;
    if (signal.aborted) return { status: 'cancelled', data: { events } };
    let socket: Socket;
    try { socket = this.connect(this.config.bop!.subscriptionUrl!); }
    catch { return { status: 'indeterminate', data: { events }, error: { code: 'SUBSCRIPTION_CONNECT', message: 'Subscription could not connect. No reconnect was attempted.' } }; }
    return new Promise((resolve) => {
      let done = false;
      let timer: ReturnType<typeof setInterval> | undefined;
      let opening: ReturnType<typeof setTimeout> | undefined;
      let lastPong = 0;
      const finish = (status: Result['status'], code?: string) => {
        if (done) return;
        done = true;
        clearInterval(timer);
        clearTimeout(opening);
        signal.removeEventListener('abort', abort);
        socket.removeEventListener('open', opened);
        socket.removeEventListener('message', message);
        socket.removeEventListener('error', error);
        socket.removeEventListener('close', closed);
        try { socket.close(); } catch { /* Closing a failed or not-yet-open connection may throw. */ }
        resolve({ status, data: { events }, ...(code ? { error: { code, message: 'Subscription stopped without a complete stream. Query missed results explicitly; no reconnect was attempted.' } } : {}) });
      };
      const send = (data: unknown) => {
        try { socket.send(JSON.stringify(data)); }
        catch { finish('indeterminate', 'SUBSCRIPTION_SEND'); }
      };
      const opened = () => {
        clearTimeout(opening);
        lastPong = Date.now();
        for (const item of requests) { send(item); if (done) return; }
        send({ type: 0, message: 'ping' });
        if (done) return;
        timer = setInterval(() => {
          if (Date.now() - lastPong >= 10000) finish('indeterminate', 'SUBSCRIPTION_HEARTBEAT');
          else send({ type: 0, message: 'ping' });
        }, 5000);
      };
      const message = (event: Event) => {
        let delivered: SubscriptionEvent;
        try {
          const data = (event as MessageEvent).data as unknown;
          assert(typeof data === 'string', 'SUBSCRIPTION_MESSAGE', 'Expected a text JSON frame.');
          assert(Buffer.byteLength(data, 'utf8') <= 1048576, 'SUBSCRIPTION_MESSAGE', 'Subscription frame exceeds the local size limit.');
          const frame = object(json.parse(data) as unknown);
          if (frame.type === 0n && frame.message === 'pong') { lastPong = Date.now(); return; }
          assert(frame.type !== -1n, 'SUBSCRIPTION_SERVER', 'Remote subscription service rejected the connection.');
          assert(typeof frame.type === 'bigint' && requests.some((item) => BigInt(item.type) === frame.type), 'SUBSCRIPTION_MESSAGE', 'Unexpected subscription type.');
          const payload = object(frame.message);
          if (frame.type === 1n) assert(uint(payload.chain_id, 'chain_id').toString() === BOP_CHAIN_ID, 'SUBSCRIPTION_NETWORK', 'Unsupported ledger chain_id.');
          delivered = { type: Number(frame.type) as SubscriptionEvent['type'], message: payload };
        } catch { finish('indeterminate', 'SUBSCRIPTION_PROTOCOL'); return; }
        try { events++; receive(delivered); }
        catch { finish('failed', 'SUBSCRIPTION_CONSUMER'); }
      };
      const error = () => finish('indeterminate', 'SUBSCRIPTION_CONNECTION');
      const closed = () => finish('indeterminate', 'SUBSCRIPTION_CLOSED');
      const abort = () => finish('cancelled');
      socket.addEventListener('open', opened);
      socket.addEventListener('message', message);
      socket.addEventListener('error', error);
      socket.addEventListener('close', closed);
      signal.addEventListener('abort', abort, { once: true });
      opening = setTimeout(() => finish('indeterminate', 'SUBSCRIPTION_TIMEOUT'), 15000);
      if (signal.aborted) abort();
    });
  }
}
