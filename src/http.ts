import { assert, json, ToolError } from './core.js';

export type Transport = typeof fetch;

export class Http {
  constructor(private readonly fetcher: Transport = fetch, private readonly timeoutMs = 15000) {}

  async request(url: URL, method: 'GET' | 'POST', body?: unknown, headers: Record<string, string> = {}, write = false): Promise<Response> {
    assert(url.protocol === 'https:' && !url.username && !url.password, 'TARGET', 'Only approved HTTPS targets are accepted.');
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const response = await this.fetcher(url, { method, headers: { 'content-type': 'application/json', ...headers }, ...(body === undefined ? {} : { body: json.stringify(body) }), signal: controller.signal, redirect: 'error' });
      if (!response.ok) throw new ToolError('HTTP', `Remote service returned HTTP ${response.status}.`, write ? 'indeterminate' : 'failed');
      // Consume while the timeout remains active; a stalled body is a timeout too.
      const bytes = await response.arrayBuffer();
      return new Response(bytes, { status: response.status, headers: response.headers });
    } catch (error) {
      if (error instanceof ToolError) throw error;
      throw new ToolError('NETWORK', write ? 'Write result is unknown. Query using saved identifiers; do not resubmit automatically.' : 'Read failed or timed out. No result can be inferred.', write ? 'indeterminate' : 'failed');
    } finally { clearTimeout(timer); }
  }

  async data(url: URL, method: 'GET' | 'POST', body?: unknown, headers?: Record<string, string>, write = false): Promise<unknown> {
    const response = await this.request(url, method, body, headers, write);
    try { return json.parse(await response.text()) as unknown; }
    catch { throw new ToolError('RESPONSE', 'Remote service returned invalid JSON.', write ? 'indeterminate' : 'failed'); }
  }
}

export function endpoint(base: string, path: string): URL {
  assert(!path.startsWith('/') && !path.includes('..') && !path.includes('://'), 'PATH', 'Expected an approved relative API path.');
  return new URL(path, base.endsWith('/') ? base : `${base}/`);
}
