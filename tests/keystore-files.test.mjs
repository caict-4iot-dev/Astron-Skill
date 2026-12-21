import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import fs from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { createHash } from 'node:crypto';
import encryption from '@caict-bif/bif-encryption';
import { importKeystore, signKeystoreTransaction } from '../dist/keystore.js';
import { KeystoreFiles, localStateDirectory, localRecordDirectory, checkLocalRecord } from '../dist/keystore-files.js';
import { buildTransaction } from '../dist/transactions.js';
import { verifySignature } from '../dist/offline.js';

const secret = 'SECRET_CANARY_synthetic_password';
const key = encryption.privateKeyManagerByKey(encryption.getEncPrivateKeyByRaw(Array(32).fill(17), encryption.CRYPTO_ED25519));
const imported = importKeystore(key.encPrivateKey, secret);

async function fixture(t) {
  const root = await fs.realpath(await fs.mkdtemp(join(tmpdir(), 'astron-keystore-')));
  const variable = process.platform === 'win32' ? 'LOCALAPPDATA' : process.platform === 'darwin' ? 'HOME' : 'XDG_STATE_HOME';
  const before = process.env[variable];
  process.env[variable] = root;
  t.after(async () => {
    if (before === undefined) delete process.env[variable]; else process.env[variable] = before;
    const resolved = resolve(root);
    const temp = await fs.realpath(tmpdir());
    assert.ok(relative(temp, resolved) && !relative(temp, resolved).startsWith('..'));
    await fs.rm(resolved, { recursive: true, force: true });
  });
  if (process.platform === 'darwin') await fs.mkdir(join(root, 'Library', 'Application Support'), { recursive: true });
  const files = new KeystoreFiles();
  return { root, files, file: join(files.directory, 'keystores', `${createHash('sha256').update(key.encPublicKey).digest('hex')}.json`) };
}

test('local key file import checks identity, protects output and refuses overwrite', async t => {
  const { root, files, file } = await fixture(t);
  const path = join(root, 'private', 'synthetic.txt');
  if (process.platform === 'win32') {
    const p = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', resolve('scripts/state-acl.ps1'), 'create', dirname(path)]);
    assert.equal(p.status, 0);
  } else await fs.mkdir(dirname(path), { mode: 0o700 });
  await fs.writeFile(path, key.encPrivateKey, { mode: 0o600 });
  const other = encryption.getBidAndKeyPair().encPublicKey;
  await assert.rejects(files.importFile(path, other, secret), { code: 'KEYSTORE_IMPORT' });
  const result = await files.importFile(path, key.encPublicKey, secret);
  assert.equal(result.identity.publicKey, key.encPublicKey);
  const saved = await fs.readFile(file, 'utf8');
  for (const value of [secret, key.encPrivateKey]) assert.ok(!(JSON.stringify(result) + saved).includes(value));
  await assert.rejects(files.importFile(path, key.encPublicKey, secret), { code: 'KEYSTORE_IMPORT' });
  assert.equal(await fs.readFile(file, 'utf8'), saved);
  const request = join(root, 'input.json');
  await fs.writeFile(request, JSON.stringify({ file: path, publicKey: key.encPublicKey }));
  const cli = spawnSync(process.execPath, ['dist/cli.js', 'keystore', 'import-file', '--input', request], { encoding: 'utf8' });
  assert.match(cli.stdout, /LOCAL_CONSOLE/u);
});

function acl(path, body) {
  const program = join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const result = spawnSync(program, ['-NoProfile', '-NonInteractive', '-Command', `$ErrorActionPreference='Stop'; $p=$env:ASTRON_ACL_TEST_PATH; ${body}`], { env: { ...process.env, ASTRON_ACL_TEST_PATH: path }, encoding: 'utf8', windowsHide: true });
  assert.equal(result.status, 0, result.stderr);
  return result.stdout.trim();
}

test('state directory follows the native absolute per-user state location and is snapshotted', async (t) => {
  const f = await fixture(t);
  const expected = join(f.root, ...(process.platform === 'darwin' ? ['Library', 'Application Support'] : []), 'astron-skill');
  assert.equal(localStateDirectory(), expected);
  assert.equal(f.files.directory, expected);
  if (process.platform !== 'darwin') {
    const variable = process.platform === 'win32' ? 'LOCALAPPDATA' : 'XDG_STATE_HOME';
    process.env[variable] = 'relative-state';
    assert.throws(() => new KeystoreFiles(), { code: 'STATE_PATH' });
    assert.equal(f.files.directory, expected);
  }
});

for (const [name, crypto] of [['ED25519', encryption.CRYPTO_ED25519], ['SM2', encryption.CRYPTO_SM2]]) test(`private encrypted ${name} file restores an identity for inspected signing, never plaintext`, async (t) => {
  const f = await fixture(t);
  const identity = encryption.privateKeyManagerByKey(encryption.getEncPrivateKeyByRaw(Array(32).fill(18), crypto));
  const created = importKeystore(identity.encPrivateKey, secret);
  const saved = await f.files.save(created.keystore, identity.encPublicKey);
  assert.equal(saved.identityVerified, false);
  const stored = await fs.readFile(saved.file, 'utf8');
  assert.ok(!stored.includes(identity.encPrivateKey));
  assert.ok(!stored.includes(secret));
  assert.deepEqual(JSON.parse(stored), created.keystore);
  const loaded = await f.files.load(identity.encPublicKey);
  assert.equal(loaded.identityVerified, false);
  const built = buildTransaction({ sourceAddress: identity.encAddress, nonce: '1', feeLimitUnits: '1000', gasPriceUnits: '1', ceilLedgerSeq: '999', chainId: '99', domainId: '0', operations: [{ kind: 'transfer', destAddress: key.encAddress, amountUnits: '1' }] });
  const signed = signKeystoreTransaction(loaded.keystore, secret, identity.encPublicKey, built.blob, built.transaction);
  assert.equal(verifySignature(built.blob, signed, identity.encPublicKey), true);
  assert.throws(() => signKeystoreTransaction(loaded.keystore, 'wrong', identity.encPublicKey, built.blob, built.transaction), { code: 'KEYSTORE_UNLOCK' });
  if (process.platform === 'win32') {
    assert.equal(acl(dirname(saved.file), '$a=[System.IO.Directory]::GetAccessControl($p); [Console]::Write($a.AreAccessRulesProtected)'), 'True');
    const sids = acl(saved.file, '$a=[System.IO.File]::GetAccessControl($p); $ids=@(); foreach($r in $a.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])) {$ids+=$r.IdentityReference.Value}; [Console]::Write($ids -join ",")');
    assert.ok(!sids.includes('S-1-1-0'));
    assert.ok(!sids.includes('S-1-5-32-545'));
  } else {
    assert.equal((await fs.stat(dirname(saved.file))).mode & 0o777, 0o700);
    assert.equal((await fs.stat(saved.file)).mode & 0o777, 0o600);
  }
});

test('existing encrypted file is never overwritten, including concurrent saves', async (t) => {
  const f = await fixture(t);
  const results = await Promise.allSettled([f.files.save(imported.keystore, key.encPublicKey), f.files.save(imported.keystore, key.encPublicKey)]);
  assert.equal(results.filter((value) => value.status === 'fulfilled').length, 1);
  const before = await fs.readFile(f.file);
  await assert.rejects(f.files.save(imported.keystore, key.encPublicKey), { code: 'KEYSTORE_FILE' });
  assert.deepEqual(await fs.readFile(f.file), before);
});

test('plugin store without address is bound to the explicitly selected public key, not authenticated by save', async (t) => {
  const f = await fixture(t);
  const { address: _address, ...plugin } = imported.keystore;
  const result = await f.files.save(plugin, key.encPublicKey);
  assert.equal(result.identityVerified, false);
  assert.equal((await f.files.load(key.encPublicKey)).keystore.address, key.encAddress);
  await assert.rejects(f.files.load(encryption.generate().encPublicKey), { code: 'KEYSTORE_FILE' });
  assert.equal(encryption.getPrivateKeyByKeystore((await f.files.load(key.encPublicKey)).keystore, secret), key.encPrivateKey);
});

test('missing file does not create a local state directory', async (t) => {
  const f = await fixture(t);
  await assert.rejects(f.files.load(key.encPublicKey), { code: 'KEYSTORE_FILE' });
  await assert.rejects(fs.lstat(f.files.directory), { code: 'ENOENT' });
});

test('Windows ACL helper unavailable never falls back to mode bits', { skip: process.platform !== 'win32' }, async (t) => {
  const f = await fixture(t);
  const before = process.env.SystemRoot;
  process.env.SystemRoot = f.root;
  try {
    await assert.rejects(f.files.save(imported.keystore, key.encPublicKey), { code: 'STATE_PERMISSIONS' });
    await assert.rejects(fs.lstat(f.files.directory), { code: 'ENOENT' });
  } finally { process.env.SystemRoot = before; }
});

test('invalid stores and mismatched selected identity stop before directory creation', async (t) => {
  const f = await fixture(t);
  for (const value of [{ ...imported.keystore, privateKey: key.encPrivateKey }, { ...imported.keystore, version: 0 }, { ...imported.keystore, scrypt_params: { ...imported.keystore.scrypt_params, n: 1073741824 } }]) {
    await assert.rejects(f.files.save(value, key.encPublicKey), { code: 'KEYSTORE_FORMAT' });
  }
  await assert.rejects(f.files.save({ ...imported.keystore, address: encryption.generate().encAddress }, key.encPublicKey), { code: 'KEYSTORE_IDENTITY' });
  await assert.rejects(fs.lstat(f.files.directory), { code: 'ENOENT' });
});

test('load rejects duplicate keys, oversized data, invalid UTF-8, plaintext and address substitution without echo', async (t) => {
  const f = await fixture(t);
  await f.files.save(imported.keystore, key.encPublicKey);
  const encoded = JSON.stringify(imported.keystore);
  for (const value of [`${encoded.slice(0, -1)},"version":1}`, 'x'.repeat(4097), Buffer.from([0xff, 0xfe]), JSON.stringify({ privateKey: 'SECRET_CANARY' }), JSON.stringify({ ...imported.keystore, address: encryption.generate().encAddress })]) {
    await fs.writeFile(f.file, value);
    await assert.rejects(f.files.load(key.encPublicKey), (error) => {
      assert.ok(['KEYSTORE_FILE', 'KEYSTORE_FORMAT', 'KEYSTORE_IDENTITY'].includes(error.code));
      assert.ok(!error.message.includes('SECRET_CANARY'));
      assert.ok(!error.message.includes(f.root));
      return true;
    });
  }
});

test('unsafe existing directory is rejected without changing its permissions', async (t) => {
  const f = await fixture(t);
  await fs.mkdir(f.files.directory, { mode: 0o755 });
  const before = process.platform === 'win32' ? acl(f.files.directory, '[Console]::Write([System.IO.Directory]::GetAccessControl($p).Sddl)') : (await fs.stat(f.files.directory)).mode;
  await assert.rejects(f.files.save(imported.keystore, key.encPublicKey), { code: 'STATE_PERMISSIONS' });
  const after = process.platform === 'win32' ? acl(f.files.directory, '[Console]::Write([System.IO.Directory]::GetAccessControl($p).Sddl)') : (await fs.stat(f.files.directory)).mode;
  assert.equal(after, before);
  await assert.rejects(fs.lstat(f.file), { code: 'ENOENT' });
});

test('overly broad file permissions are rejected on read', async (t) => {
  const f = await fixture(t);
  await f.files.save(imported.keystore, key.encPublicKey);
  if (process.platform === 'win32') acl(f.file, '$a=[System.IO.File]::GetAccessControl($p); $s=[System.Security.Principal.SecurityIdentifier]::new("S-1-1-0"); $r=[System.Security.AccessControl.FileSystemAccessRule]::new($s,"Read","Allow"); $a.AddAccessRule($r); [System.IO.File]::SetAccessControl($p,$a)');
  else await fs.chmod(f.file, 0o644);
  await assert.rejects(f.files.load(key.encPublicKey), { code: 'STATE_PERMISSIONS' });
});

test('directory links and file hard links are rejected without touching the linked target', async (t) => {
  const f = await fixture(t);
  const other = join(f.root, 'other');
  await fs.mkdir(other);
  await fs.symlink(other, f.files.directory, process.platform === 'win32' ? 'junction' : 'dir');
  await assert.rejects(f.files.save(imported.keystore, key.encPublicKey), { code: 'STATE_PERMISSIONS' });
  assert.deepEqual(await fs.readdir(other), []);
  await fs.unlink(f.files.directory);
  await f.files.save(imported.keystore, key.encPublicKey);
  await fs.link(f.file, join(f.root, 'copy.json'));
  await assert.rejects(f.files.load(key.encPublicKey), { code: 'STATE_PERMISSIONS' });
});

test('write and sync faults remove only the newly created encrypted file, leaving no success receipt', async (t) => {
  const f = await fixture(t);
  const original = fs.open;
  for (const failedMethod of ['writeFile', 'sync']) {
    fs.open = async (...args) => {
      const handle = await original(...args);
      if (args[1] === 'wx') handle[failedMethod] = async () => { throw new Error('SECRET_CANARY_disk_fault'); };
      return handle;
    };
    syncBuiltinESMExports();
    try {
      await assert.rejects(f.files.save(imported.keystore, key.encPublicKey), (error) => error.code === 'KEYSTORE_FILE' && !error.message.includes('SECRET_CANARY'));
      await assert.rejects(fs.lstat(f.file), { code: 'ENOENT' });
    } finally { fs.open = original; syncBuiltinESMExports(); }
  }
  assert.ok(await f.files.save(imported.keystore, key.encPublicKey));
});

test('close errors are redacted for save and load', async (t) => {
  const f = await fixture(t);
  const original = fs.open;
  fs.open = async (...args) => {
    const handle = await original(...args);
    const close = handle.close.bind(handle);
    handle.close = async () => { await close(); throw new Error('SECRET_CANARY_close'); };
    return handle;
  };
  syncBuiltinESMExports();
  try {
    await assert.rejects(f.files.save(imported.keystore, key.encPublicKey), (error) => error.code === 'KEYSTORE_FILE' && !error.message.includes('SECRET_CANARY'));
    await assert.rejects(f.files.load(key.encPublicKey), (error) => error.code === 'KEYSTORE_FILE' && !error.message.includes('SECRET_CANARY'));
  } finally { fs.open = original; syncBuiltinESMExports(); }
});

for (const [name, crypto] of [['ED25519', encryption.CRYPTO_ED25519], ['SM2', encryption.CRYPTO_SM2]]) test(`file rekey preserves ${name} identity and replaces only encrypted bytes`, async (t) => {
  const { files } = await fixture(t);
  const identity = encryption.privateKeyManagerByKey(encryption.getEncPrivateKeyByRaw(Array(32).fill(19), crypto));
  const initial = importKeystore(identity.encPrivateKey, secret);
  const saved = await files.save(initial.keystore, identity.encPublicKey);
  const result = await files.rekey(identity.encPublicKey, secret, 'SYNTHETIC_NEW_PASSWORD');
  assert.deepEqual(result, { file: saved.file, identityVerified: true });
  const loaded = await files.load(identity.encPublicKey);
  assert.equal(encryption.getPrivateKeyByKeystore(loaded.keystore, 'SYNTHETIC_NEW_PASSWORD'), identity.encPrivateKey);
  assert.throws(() => encryption.getPrivateKeyByKeystore(loaded.keystore, secret));
  const bytes = await fs.readFile(saved.file, 'utf8');
  assert.ok(!bytes.includes(identity.encPrivateKey) && !bytes.includes('SYNTHETIC_NEW_PASSWORD') && !bytes.includes(secret));
  assert.deepEqual(await fs.readdir(dirname(saved.file)), [saved.file.split(/[\\/]/u).at(-1)]);
});

test('wrong old password, empty new password and stale lock preserve original file', async (t) => {
  const { files, file } = await fixture(t);
  await files.save(imported.keystore, key.encPublicKey);
  const before = await fs.readFile(file);
  await assert.rejects(files.rekey(key.encPublicKey, 'wrong', 'new'), { code: 'KEYSTORE_UNLOCK' });
  await assert.rejects(files.rekey(key.encPublicKey, secret, ''), { code: 'KEYSTORE_PASSWORD' });
  await fs.writeFile(`${file}.lock`, 'stale', { flag: 'wx', mode: 0o600 });
  await assert.rejects(files.rekey(key.encPublicKey, secret, 'new'), { code: 'KEYSTORE_BUSY' });
  assert.deepEqual(await fs.readFile(file), before);
  assert.equal(await fs.readFile(`${file}.lock`, 'utf8'), 'stale');
});

test('concurrent file rekey has exactly one winner', async (t) => {
  const { files, file } = await fixture(t);
  await files.save(imported.keystore, key.encPublicKey);
  const results = await Promise.allSettled([files.rekey(key.encPublicKey, secret, 'new'), files.rekey(key.encPublicKey, secret, 'other')]);
  assert.equal(results.filter((r) => r.status === 'fulfilled').length, 1);
  const winner = results[0].status === 'fulfilled' ? 'new' : 'other';
  assert.equal(encryption.getPrivateKeyByKeystore((await files.load(key.encPublicKey)).keystore, winner), key.encPrivateKey);
  assert.equal((await fs.readdir(dirname(file))).length, 1);
});

test('rekey staging write, sync, close and rename faults retain original ciphertext and redact errors', async (t) => {
  const { files, file } = await fixture(t);
  await files.save(imported.keystore, key.encPublicKey);
  const before = await fs.readFile(file);
  const originalOpen = fs.open;
  const originalRename = fs.rename;
  for (const method of ['writeFile', 'sync', 'close', 'rename']) {
    fs.open = async (...args) => {
      const handle = await originalOpen(...args);
      if (String(args[0]).endsWith('.tmp') && method !== 'rename') {
        const original = handle[method].bind(handle);
        handle[method] = async (...values) => {
          if (method === 'close') await original(...values);
          throw new Error('SECRET_CANARY_rekey_fault');
        };
      }
      return handle;
    };
    if (method === 'rename') fs.rename = async () => { throw new Error('SECRET_CANARY_rename'); };
    syncBuiltinESMExports();
    try {
      await assert.rejects(files.rekey(key.encPublicKey, secret, 'new'), (e) => e.code === 'KEYSTORE_FILE' && !e.message.includes('SECRET_CANARY'));
      assert.deepEqual(await fs.readFile(file), before);
      assert.equal((await fs.readdir(dirname(file))).length, 1);
    } finally { fs.open = originalOpen; fs.rename = originalRename; syncBuiltinESMExports(); }
  }
});

test('local business directories share Keystore permission checks without accepting arbitrary paths', async (t) => {
  const { files } = await fixture(t);
  await assert.rejects(localRecordDirectory('../other'), { code: 'STATE_PATH' });
  for (const kind of ['bop', 'evidence']) {
    const directory = await localRecordDirectory(kind);
    assert.equal(directory, join(files.directory, kind));
    const file = join(directory, 'record.json');
    await fs.writeFile(file, '{}', { flag: 'wx', mode: 0o600 });
    await checkLocalRecord(file);
    if (process.platform === 'win32') acl(file, '$a=[System.IO.File]::GetAccessControl($p); $s=[System.Security.Principal.SecurityIdentifier]::new("S-1-1-0"); $a.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($s,"Read","Allow")); [System.IO.File]::SetAccessControl($p,$a)');
    else await fs.chmod(file, 0o644);
    await assert.rejects(checkLocalRecord(file), { code: 'STATE_PERMISSIONS' });
  }
});

test('file replacement observed during rekey is not overwritten', async (t) => {
  const { files, file } = await fixture(t);
  await files.save(imported.keystore, key.encPublicKey);
  const original = fs.open;
  const replacement = importKeystore(key.encPrivateKey, 'SYNTHETIC_EXTERNAL_PASSWORD').keystore;
  fs.open = async (...args) => {
    const handle = await original(...args);
    if (String(args[0]).endsWith('.tmp')) {
      const sync = handle.sync.bind(handle);
      handle.sync = async () => {
        await sync();
        await fs.writeFile(file, JSON.stringify(replacement));
      };
    }
    return handle;
  };
  syncBuiltinESMExports();
  try { await assert.rejects(files.rekey(key.encPublicKey, secret, 'new'), { code: 'KEYSTORE_CHANGED' }); }
  finally { fs.open = original; syncBuiltinESMExports(); }
  assert.deepEqual(JSON.parse(await fs.readFile(file, 'utf8')), replacement);
  assert.equal((await fs.readdir(dirname(file))).length, 1);
});
