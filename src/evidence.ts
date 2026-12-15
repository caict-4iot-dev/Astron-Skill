import { createHash, randomUUID } from 'node:crypto';
import { lstat, open, readFile, rename, unlink, type FileHandle } from 'node:fs/promises';
import { basename, join } from 'node:path';
import { z } from 'zod';
import { configSchema, evidenceContractSchema, type Config } from './config.js';
import { assert, object, text, ToolError, uint, type Result } from './core.js';
import { endpoint, Http } from './http.js';
import { hashFile, validateAddress } from './offline.js';
import { checkLocalRecord, localRecordDirectory } from './keystore-files.js';
import { redactSecrets } from './redact.js';

const planSchema = z.object({
  version: z.literal(1), operationId: z.string().uuid(),
  network: z.string().min(1), chainId: z.string().min(1).optional(), endpoint: z.string().url(),
  contract: evidenceContractSchema,
  fileHash: z.string().regex(/^[a-f0-9]{64}$/u), fileName: z.string().min(1), address: z.string().min(1)
}).strict();
export type EvidencePlan = z.infer<typeof planSchema>;

export async function prepareEvidence(config: Config, path: string, address: string, fileName = basename(path)): Promise<EvidencePlan> {
  assert(config.evidence, 'CONFIG', 'Evidence is not configured.');
  assert(validateAddress(address), 'ADDRESS', 'Invalid Astron address.');
  assert(fileName.length > 0 && Array.from(fileName).length <= config.evidence.contract.fileNameMax, 'FILE_NAME', 'File name exceeds the confirmed profile limit.');
  const file = await hashFile(path);
  return { version: 1, operationId: randomUUID(), network: config.network.name, chainId: config.network.expectedChainId, endpoint: config.evidence.url, contract: config.evidence.contract, fileHash: file.hash, fileName, address };
}

export function planDigest(plan: EvidencePlan): string { return createHash('sha256').update(JSON.stringify(planSchema.parse(plan))).digest('hex'); }

async function saveRecord(path: string, record: unknown, checked = false): Promise<void> {
  const file = await open(path, 'wx', 0o600);
  try {
    if (checked) await checkLocalRecord(path);
    await file.writeFile(JSON.stringify(record)); await file.sync();
  }
  finally { await file.close(); }
}

export class Evidence {
  private token?: string;
  private session = Symbol();
  private readonly config: Config;

  constructor(config: Config, private readonly http = new Http()) {
    const parsed = configSchema.safeParse(config);
    assert(parsed.success && parsed.data.evidence, 'CONFIG', 'An international evidence deployment with a confirmed profile or explicit trial mode is required.');
    this.config = parsed.data;
  }

  private url(path: string): URL { return endpoint(this.config.evidence!.url, `astron/${path}`); }

  private async envelope(path: string, body?: unknown, write = false): Promise<unknown> {
    assert(this.token, 'SESSION', 'Authenticate in a trusted local session first.');
    const raw = object(await this.http.data(this.url(`api/${path}`), body === undefined ? 'GET' : 'POST', body, { accessToken: this.token }, write));
    let code: bigint;
    try { code = uint(raw.errorCode, 'errorCode'); }
    catch { throw new ToolError('EVIDENCE_RESPONSE', 'Unrecognized evidence envelope.', write ? 'indeterminate' : 'failed'); }
    if (code !== 0n) throw new ToolError(`EVIDENCE_${code}`, code === 3014n ? 'Duplicate hash. Query the existing record; do not resubmit.' : code === 3001n ? 'Session expired. No automatic login or request replay was performed.' : 'Evidence service rejected the request.', write ? 'indeterminate' : 'failed');
    return redactSecrets(raw.data, [this.token]);
  }

  async login(apiKey: string, apiSecret: string): Promise<void> {
    this.clearSession();
    const session = this.session;
    const raw = object(await this.http.data(this.url('bid/auth'), 'POST', { apiKey: text(apiKey, 'apiKey'), apiSecret: text(apiSecret, 'apiSecret') }));
    assert(session === this.session, 'SESSION_CHANGED', 'Authentication was superseded or cancelled. No session was installed.');
    assert(uint(raw.errorCode, 'errorCode') === 0n, 'EVIDENCE_AUTH', 'Evidence authentication failed.');
    this.token = text(object(raw.data).accessToken, 'accessToken');
  }

  clearSession(): void { this.token = undefined; this.session = Symbol(); }

  confirmationDigest(value: EvidencePlan): string {
    const plan = planSchema.parse(value);
    assert(plan.endpoint === this.config.evidence!.url && plan.chainId === this.config.network.expectedChainId && plan.network === this.config.network.name && JSON.stringify(plan.contract) === JSON.stringify(this.config.evidence!.contract), 'PLAN', 'Plan is bound to another deployment or protocol profile.');
    assert(validateAddress(plan.address) && Array.from(plan.fileName).length <= plan.contract.fileNameMax, 'PLAN', 'Invalid plan address or file name.');
    return planDigest(plan);
  }

  async executeFileLocal(value: EvidencePlan, path: string, confirm: (summary: EvidencePlan) => Promise<boolean>): Promise<Result> {
    const plan = planSchema.parse(value);
    const checkFile = async () => {
      assert((await hashFile(path)).hash === plan.fileHash, 'FILE_CHANGED', 'Selected file does not match the prepared hash. Prepare and confirm a new plan; nothing was submitted.');
    };
    await checkFile();
    return this.executeLocal(plan, async (summary) => {
      if (await confirm(summary) !== true) return false;
      await checkFile();
      return true;
    });
  }

  async executeLocal(plan: EvidencePlan, confirm: (summary: EvidencePlan) => Promise<boolean>): Promise<Result> {
    const checked = planSchema.parse(plan);
    const directory = await localRecordDirectory('evidence');
    return this.execute(checked, join(directory, `${checked.operationId}.json`), confirm, true);
  }

  async execute(plan: EvidencePlan, journal: string, confirm: (summary: EvidencePlan) => Promise<boolean>, checked = false): Promise<Result> {
    plan = planSchema.parse(plan);
    this.confirmationDigest(plan);
    assert(this.token, 'SESSION', 'Authenticate in a trusted local session first.');
    const session = this.session;
    if (await confirm(planSchema.parse(plan)) !== true) return { status: 'cancelled', operationId: plan.operationId };
    assert(session === this.session && this.token, 'SESSION_CHANGED', 'Session changed during confirmation. Nothing was submitted; confirm again in the intended session.');
    // Exclusive creation precedes submission: an existing record is never replayed.
    const record = { operationId: plan.operationId, planDigest: planDigest(plan), fileHash: plan.fileHash, fileName: plan.fileName, address: plan.address, endpoint: plan.endpoint, chainId: plan.chainId, status: 'indeterminate', createdAt: new Date().toISOString() };
    try { await saveRecord(journal, record, checked); }
    catch { throw new ToolError('JOURNAL', 'Cannot create a new operation record. Existing records are never overwritten or replayed.'); }
    try {
      assert(session === this.session && this.token, 'SESSION_CHANGED', 'Session changed before submission. Preserve the record; no submission was sent.');
      const data = object(await this.envelope('fileRecord', { fileHash: plan.fileHash, fileName: plan.fileName, address: plan.address }, true));
      const requestNo = text(data.requestNo, 'requestNo');
      const temporary = `${journal}.${randomUUID()}.tmp`;
      try {
        await saveRecord(temporary, { ...record, status: 'pending', requestNo }, checked);
        if (checked) await checkLocalRecord(journal);
        await rename(temporary, journal);
      }
      catch { return { status: 'indeterminate', operationId: plan.operationId, data: { requestNo }, warnings: ['Submission accepted but local receipt persistence failed. Preserve requestNo and query; do not resubmit.'] }; }
      finally { await unlink(temporary).catch(() => undefined); }
      return { status: 'pending', operationId: plan.operationId, data: { requestNo }, nextAction: 'Query state by requestNo. Acceptance is not confirmation.' };
    } catch (error) {
      if (error instanceof ToolError) throw new ToolError(error.code, error.message, 'indeterminate');
      throw new ToolError('EVIDENCE_SUBMISSION', 'Submission result is unknown. Preserve the journal and query by hash; do not resubmit.', 'indeterminate');
    }
  }

  async status(requestNo: string): Promise<Result> {
    const data = object(await this.envelope('stateByRequestNo', { requestNo: text(requestNo, 'requestNo') }));
    const state = uint(data.state, 'state');
    assert(state <= 3n, 'EVIDENCE_STATE', 'Unrecognized evidence state.');
    if (state === 2n) return { status: 'failed', data: { requestNo, state: '2' }, error: { code: 'EVIDENCE_CHAIN_FAILED', message: 'Platform reports chain submission failure.' } };
    return { status: state === 1n ? 'ok' : 'pending', data: { requestNo, state: state.toString() } };
  }

  async statusLocal(operationId: string): Promise<Result> {
    const record = await localOperationStatus(operationId);
    assert(record.endpoint === this.config.evidence!.url && record.chainId === this.config.network.expectedChainId, 'PLAN', 'Operation record belongs to another deployment.');
    if (!record.requestNo) return { status: 'indeterminate', operationId, data: record, nextAction: 'No requestNo was saved. Query by fileHash for investigation; do not infer this operation succeeded or resubmit.' };
    const result = await this.status(record.requestNo);
    return { ...result, operationId, warnings: ['Platform status was queried; the original local submission receipt was not changed.'] };
  }

  async info(requestNo: string): Promise<unknown> { return this.envelope('infoByRequestNo', { requestNo: text(requestNo, 'requestNo') }); }
  async lookup(fileHash: string): Promise<unknown> {
    assert(/^[a-f0-9]{64}$/u.test(fileHash), 'HASH', 'Expected lowercase SHA-256.');
    return this.envelope('fileRecordByHash', { fileHash });
  }
  async balance(): Promise<unknown> { return this.envelope('getBalance'); }
  async list(currentPage: number, pageSize: number, source?: number): Promise<unknown> {
    assert(Number.isInteger(currentPage) && currentPage >= 1 && currentPage <= 35536 && Number.isInteger(pageSize) && pageSize >= 1 && pageSize <= 100 && (source === undefined || source === 0 || source === 1), 'INPUT', 'Invalid evidence pagination or source.');
    return this.envelope('list', { currentPage, pageSize, ...(source === undefined ? {} : { source }) });
  }

  async verify(path: string, requestNo?: string): Promise<unknown> {
    const local = await hashFile(path);
    const record = object(requestNo ? await this.info(requestNo) : await this.lookup(local.hash));
    assert(typeof record.fileHash === 'string' && /^[a-fA-F0-9]{64}$/u.test(record.fileHash), 'EVIDENCE_RECORD', 'Record has no valid fileHash.');
    return { matches: local.hash === record.fileHash.toLowerCase(), localHash: local.hash, recordedHash: record.fileHash, record, limitation: 'Hash matching does not establish truth, ownership or legal compliance.' };
  }

  async certificate(requestNo: string, output: string, lang: 'cn' | 'en' = 'en'): Promise<unknown> {
    assert(lang === 'cn' || lang === 'en', 'INPUT', 'lang must be cn or en.');
    assert(this.token, 'SESSION', 'Authenticate in a trusted local session first.');
    const result = await this.status(requestNo);
    assert(result.status === 'ok', 'CERTIFICATE_PENDING', 'Certificate requires confirmed successful evidence state.');
    const response = await this.http.request(this.url('api/download/pdf'), 'POST', { requestNo, lang }, { accessToken: this.token });
    const bytes = Buffer.from(await response.arrayBuffer());
    assert(bytes.subarray(0, 5).toString('ascii') === '%PDF-' && response.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase() === 'application/pdf', 'CERTIFICATE', 'The service did not return a PDF. No file was saved.');
    let file: FileHandle | undefined;
    let created: Awaited<ReturnType<FileHandle['stat']>> | undefined;
    try {
      file = await open(output, 'wx', 0o600);
      created = await file.stat();
      await file.writeFile(bytes);
      await file.sync();
      await file.close();
      file = undefined;
    } catch {
      await file?.close().catch(() => undefined);
      const current = created ? await lstat(output).catch(() => undefined) : undefined;
      if (created && current && created.dev === current.dev && created.ino === current.ino) await unlink(output).catch(() => undefined);
      throw new ToolError('CERTIFICATE_FILE', 'Certificate could not be saved completely. Existing files were not overwritten. Query remains valid; retry only the download to a new path if needed.');
    }
    return { requestNo, output, bytes: bytes.length, independentlyVerified: false };
  }
}

export async function operationStatus(path: string): Promise<unknown> {
  return readOperation(path);
}

async function readOperation(path: string) {
  return z.object({
    operationId: z.string().uuid(), planDigest: z.string().regex(/^[a-f0-9]{64}$/u),
    fileHash: z.string().regex(/^[a-f0-9]{64}$/u), fileName: z.string(), address: z.string(),
    endpoint: z.string().url(), chainId: z.string().min(1).optional(), status: z.enum(['pending', 'indeterminate']),
    createdAt: z.string().datetime(), requestNo: z.string().min(1).optional()
  }).strict().parse(JSON.parse(await readFile(path, 'utf8')));
}

export async function localOperationStatus(operationId: string) {
  assert(z.string().uuid().safeParse(operationId).success, 'OPERATION_ID', 'Expected an operation UUID.');
  const path = join(await localRecordDirectory('evidence'), `${operationId}.json`);
  try {
    await checkLocalRecord(path);
    const record = await readOperation(path);
    await checkLocalRecord(path);
    assert(record.operationId === operationId, 'JOURNAL', 'Operation record does not match the selected identifier.');
    return record;
  } catch (error) {
    if (error instanceof ToolError) throw error;
    throw new ToolError('JOURNAL', 'Local operation record could not be read or validated. No raw file content or filesystem error was emitted.');
  }
}
