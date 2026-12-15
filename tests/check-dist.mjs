import { execFileSync } from 'node:child_process';
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import assert from 'node:assert/strict';

const output = await mkdtemp(join(tmpdir(), 'astron-dist-'));
try {
  execFileSync(process.execPath, ['node_modules/typescript/bin/tsc', '-p', 'tsconfig.json', '--outDir', output], { stdio: 'inherit' });
  const expected = await readdir(output, { recursive: true });
  assert.deepEqual((await readdir('dist', { recursive: true })).sort(), expected.sort(), 'Unexpected dist file list');
  for (const file of await readdir(output, { recursive: true, withFileTypes: true })) {
    if (!file.isFile()) continue;
    const path = join(file.parentPath, file.name);
    const actual = await readFile(join('dist', path.slice(output.length + 1)));
    assert.ok(actual.equals(await readFile(path)), `Outdated dist: ${file.name}`);
  }
} finally {
  await rm(output, { recursive: true });
}
