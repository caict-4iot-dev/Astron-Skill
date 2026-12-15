import assert from 'node:assert/strict';
import { mkdtemp, realpath, mkdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';

export async function localStateFixture(t) {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'astron-local-records-')));
  const variable = process.platform === 'win32' ? 'LOCALAPPDATA' : process.platform === 'darwin' ? 'HOME' : 'XDG_STATE_HOME';
  const before = process.env[variable];
  process.env[variable] = root;
  t.after(async () => {
    if (before === undefined) delete process.env[variable]; else process.env[variable] = before;
    const path = relative(await realpath(tmpdir()), root);
    assert.ok(path && !path.startsWith('..'));
    await rm(root, { recursive: true, force: true });
  });
  if (process.platform === 'darwin') await mkdir(join(root, 'Library', 'Application Support'), { recursive: true });
  return root;
}
