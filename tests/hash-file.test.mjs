import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { hashFile } from '../dist/offline.js';

test('hashFile hashes all buffer boundaries and empty files', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'astron-hash-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = join(directory, 'synthetic.bin');
  for (const size of [0, 65535, 65536, 65537, 150000]) {
    const bytes = Buffer.alloc(size, 197);
    await writeFile(path, bytes);
    assert.deepEqual(await hashFile(path), { algorithm: 'sha256', hash: createHash('sha256').update(bytes).digest('hex'), bytes: String(size) });
  }
});

for (const scenario of ['append', 'truncate', 'overwrite', 'read-error']) test(`hashFile rejects ${scenario} during reading and closes its handle`, async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'astron-hash-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = join(directory, 'synthetic.bin');
  await writeFile(path, Buffer.alloc(150000, 1));
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', `
    import assert from 'node:assert/strict';
    import fs from 'node:fs/promises';
    import { syncBuiltinESMExports } from 'node:module';
    import { hashFile } from './dist/offline.js';
    const path = ${JSON.stringify(path)};
    const scenario = ${JSON.stringify(scenario)};
    const open = fs.open;
    let closed = false;
    fs.open = async (...args) => {
      const file = await open(...args);
      const read = file.read.bind(file);
      const close = file.close.bind(file);
      let changed = false;
      file.close = async () => { closed = true; return close(); };
      file.read = async (...values) => {
        const result = await read(...values);
        if (!changed) {
          changed = true;
          if (scenario === 'read-error') throw new Error('SYNTHETIC_READ_FAILURE');
          if (scenario === 'append') await fs.appendFile(path, 'appended');
          if (scenario === 'truncate') await fs.truncate(path, 0);
          if (scenario === 'overwrite') {
            await fs.writeFile(path, Buffer.alloc(150000, 2));
            await fs.utimes(path, new Date(1000), new Date(1000));
          }
        }
        return result;
      };
      return file;
    };
    syncBuiltinESMExports();
    await assert.rejects(hashFile(path), scenario === 'read-error' ? /SYNTHETIC_READ_FAILURE/ : { code: 'FILE_CHANGED' });
    assert.equal(closed, true);
  `], { encoding: 'utf8', cwd: new URL('../', import.meta.url) });
  assert.equal(child.status, 0, child.stderr);
});
