import { type Config } from './config.js';
import { type Result } from './core.js';
type Socket = Pick<WebSocket, 'addEventListener' | 'removeEventListener' | 'send' | 'close'>;
export type SubscriptionEvent = {
    type: 1 | 2 | 3 | 4;
    message: Record<string, unknown>;
};
export declare function subscriptionRequests(value: unknown): ({
    type: 1;
} | {
    type: 2 | 3 | 4;
    message: string[];
})[];
export declare class BopSubscriptions {
    private readonly connect;
    private readonly config;
    constructor(config: Config, connect?: (url: string) => Socket);
    collect(value: unknown): Promise<Result>;
    watch(value: unknown, receive: (event: SubscriptionEvent) => void, signal: AbortSignal): Promise<Result>;
}
export {};
