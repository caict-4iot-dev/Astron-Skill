import { execFile } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, mkdir, open, rename, unlink } from 'node:fs/promises';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import JSONbig from 'json-bigint';
import { assert, ToolError } from './core.js';
import { importKeystore, inspectKeystore, rekeyKeystore } from './keystore.js';
import { publicIdentity } from './offline.js';
const run = promisify(execFile);
const strictJson = JSONbig({ strict: true, protoAction: 'error', constructorAction: 'error' });
const maxBytes = 4096;
export function localStateDirectory() {
    const home = homedir();
    const base = process.platform === 'win32' ? process.env.LOCALAPPDATA ?? join(home, 'AppData', 'Local')
        : process.platform === 'darwin' ? join(home, 'Library', 'Application Support')
            : process.platform === 'linux' ? process.env.XDG_STATE_HOME ?? join(home, '.local', 'state') : undefined;
    assert(base && isAbsolute(base), 'STATE_PATH', 'An absolute local user state directory is required on Windows, Linux or macOS.');
    return join(resolve(base), 'astron-skill');
}
async function noLinks(path) {
    let current = resolve(path);
    while (true) {
        try {
            assert(!(await lstat(current)).isSymbolicLink(), 'STATE_PERMISSIONS', 'Symbolic links are not accepted in the local state path.');
        }
        catch (error) {
            if (!(error instanceof Error && 'code' in error && error.code === 'ENOENT'))
                throw error;
        }
        const parent = dirname(current);
        if (parent === current)
            return;
        current = parent;
    }
}
async function windowsAcl(path, action, sourceFile = false) {
    const systemRoot = process.env.SystemRoot;
    assert(systemRoot && isAbsolute(systemRoot), 'STATE_PERMISSIONS', 'Windows system PowerShell is required for local access control.');
    try {
        await run(join(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'), [
            '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File',
            fileURLToPath(new URL('../scripts/state-acl.ps1', import.meta.url)), '-Action', action, '-Path', path, ...(sourceFile ? ['-SourceFile'] : [])
        ], { windowsHide: true, timeout: 15000, maxBuffer: 4096 });
    }
    catch {
        throw new ToolError('STATE_PERMISSIONS', 'Local state access control could not be established or verified. Existing permissions were not changed.');
    }
}
async function check(path, directory, sourceFile = false) {
    await noLinks(path);
    const stat = await lstat(path);
    assert(directory ? stat.isDirectory() : stat.isFile() && stat.nlink === 1, 'STATE_PERMISSIONS', 'Local state must use regular private directories and single-link files.');
    if (process.platform === 'win32')
        await windowsAcl(path, 'check', sourceFile);
    else
        assert(stat.uid === process.getuid() && (stat.mode & 0o077) === 0 && (stat.mode & 0o700) === (directory ? 0o700 : 0o600), 'STATE_PERMISSIONS', 'Local state must be owned by this user with directory mode 0700 and file mode 0600.');
}
async function privateDirectory(path) {
    await noLinks(path);
    if (process.platform === 'win32')
        await windowsAcl(path, 'create');
    else {
        try {
            await mkdir(path, { mode: 0o700 });
        }
        catch (error) {
            if (!(error instanceof Error && 'code' in error && error.code === 'EEXIST'))
                throw error;
        }
    }
    await check(path, true);
}
export async function localRecordDirectory(kind) {
    assert(kind === 'bop' || kind === 'evidence' || kind === 'did', 'STATE_PATH', 'Expected a supported local business record category.');
    const directory = localStateDirectory();
    try {
        const base = dirname(directory);
        await noLinks(base);
        if (process.platform !== 'win32')
            await mkdir(base, { recursive: true, mode: 0o700 });
        await privateDirectory(directory);
        const records = join(directory, kind);
        await privateDirectory(records);
        return records;
    }
    catch (error) {
        if (error instanceof ToolError)
            throw error;
        throw new ToolError('STATE_PERMISSIONS', 'Local operation storage could not be established or verified.');
    }
}
export async function checkLocalRecord(path) {
    await check(dirname(dirname(path)), true);
    await check(dirname(path), true);
    await check(path, false);
}
export async function localBopAccountDirectory(account) {
    assert(/^[a-f0-9]{64}$/u.test(account), 'STATE_PATH', 'Expected a local account record identifier.');
    const directory = join(await localRecordDirectory('bop'), account);
    await privateDirectory(directory);
    return directory;
}
// Internal encrypted-file storage only. It does not unlock keys or authorize signing.
export class KeystoreFiles {
    directory = localStateDirectory();
    path(publicKey) {
        return join(this.directory, 'keystores', `${createHash('sha256').update(publicIdentity(publicKey).publicKey).digest('hex')}.json`);
    }
    async directories(create) {
        if (create) {
            const base = dirname(this.directory);
            await noLinks(base);
            if (process.platform !== 'win32')
                await mkdir(base, { recursive: true, mode: 0o700 });
            await privateDirectory(this.directory);
            await privateDirectory(join(this.directory, 'keystores'));
        }
        else {
            await check(this.directory, true);
            await check(join(this.directory, 'keystores'), true);
        }
    }
    async importFile(path, expectedPublicKey, password) {
        const expected = publicIdentity(expectedPublicKey);
        const buffer = Buffer.alloc(16385);
        try {
            assert(isAbsolute(path) && !path.startsWith('\\') && !path.startsWith('//'), 'INPUT', 'Use an absolute local path.');
            await check(path, false, true);
            const before = await lstat(path);
            const handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
            try {
                const stat = await handle.stat();
                if (!stat.isFile() || stat.nlink !== 1 || stat.dev !== before.dev || stat.ino !== before.ino || stat.size > 16384)
                    throw new Error();
                const { bytesRead } = await handle.read(buffer);
                if (bytesRead !== stat.size)
                    throw new Error();
                const content = buffer.toString('utf8', 0, bytesRead);
                const keys = content.match(/pri[A-Za-z0-9]+/gu) ?? [];
                if (keys.length !== 1)
                    throw new Error();
                const key = keys[0];
                const created = importKeystore(key, password);
                if (created.identity.publicKey !== expected.publicKey)
                    throw new Error();
                await this.save(created.keystore, expected.publicKey);
                return { identity: expected, encryptedFileSaved: true };
            }
            finally {
                await handle.close();
            }
        }
        catch {
            throw new ToolError('KEYSTORE_IMPORT', 'Check private file permissions, key format, expected identity and existing Keystore.');
        }
        finally {
            buffer.fill(0);
        }
    }
    async save(value, expectedPublicKey) {
        const store = inspectKeystore(value, expectedPublicKey);
        const bytes = Buffer.from(JSON.stringify(store));
        assert(bytes.length <= maxBytes, 'KEYSTORE_FILE', 'Encrypted Keystore exceeds the supported file size.');
        const file = this.path(expectedPublicKey);
        let handle;
        try {
            await this.directories(true);
            handle = await open(file, 'wx', 0o600);
            if (process.platform === 'win32')
                await windowsAcl(file, 'create');
            await check(file, false);
            await handle.writeFile(bytes);
            await handle.sync();
            await handle.close();
            handle = undefined;
            return { file, identityVerified: false };
        }
        catch (error) {
            if (handle) {
                const created = await handle.stat().catch(() => undefined);
                await handle.close().catch(() => undefined);
                handle = undefined;
                const current = await lstat(file).catch(() => undefined);
                if (created && current && created.dev === current.dev && created.ino === current.ino)
                    await unlink(file).catch(() => undefined);
            }
            if (error instanceof ToolError)
                throw error;
            throw new ToolError('KEYSTORE_FILE', 'Encrypted Keystore could not be saved. Existing files are never overwritten; no key, password or raw filesystem error was emitted.');
        }
        finally {
            await handle?.close().catch(() => undefined);
        }
    }
    async load(expectedPublicKey) {
        const file = this.path(expectedPublicKey);
        let handle;
        try {
            await this.directories(false);
            await check(file, false);
            handle = await open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
            const opened = await handle.stat();
            const current = await lstat(file);
            assert(opened.isFile() && opened.nlink === 1 && opened.dev === current.dev && opened.ino === current.ino && opened.size <= maxBytes, 'KEYSTORE_FILE', 'Expected a bounded regular encrypted Keystore file.');
            const bytes = Buffer.alloc(maxBytes + 1);
            let length = 0;
            while (length < bytes.length) {
                const { bytesRead } = await handle.read(bytes, length, bytes.length - length, null);
                if (!bytesRead)
                    break;
                length += bytesRead;
            }
            assert(length <= maxBytes, 'KEYSTORE_FILE', 'Encrypted Keystore exceeds the supported file size.');
            const value = strictJson.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, length)));
            const keystore = inspectKeystore(value, expectedPublicKey);
            await handle.close();
            handle = undefined;
            return { keystore, identityVerified: false };
        }
        catch (error) {
            if (error instanceof ToolError)
                throw error;
            throw new ToolError('KEYSTORE_FILE', 'Encrypted Keystore could not be read. Check local permissions, format and selected public identity; no file content or raw error was emitted.');
        }
        finally {
            await handle?.close().catch(() => undefined);
        }
    }
    async rekey(expectedPublicKey, oldPassword, newPassword) {
        const file = this.path(expectedPublicKey);
        const lock = `${file}.lock`;
        const temporary = `${file}.${randomUUID()}.tmp`;
        let held;
        let staged;
        try {
            await this.directories(false);
            try {
                held = await open(lock, 'wx', 0o600);
            }
            catch {
                throw new ToolError('KEYSTORE_BUSY', 'Keystore modification is active or a stale lock requires manual inspection. No automatic lock recovery was performed.');
            }
            await check(lock, false);
            const before = await lstat(file);
            const loaded = await this.load(expectedPublicKey);
            const changed = rekeyKeystore(loaded.keystore, oldPassword, newPassword, expectedPublicKey);
            staged = await open(temporary, 'wx', 0o600);
            await check(temporary, false);
            await staged.writeFile(JSON.stringify(changed.keystore));
            await staged.sync();
            await staged.close();
            staged = undefined;
            await this.directories(false);
            await check(file, false);
            const current = await lstat(file);
            assert(before.dev === current.dev && before.ino === current.ino && before.size === current.size && before.mtimeMs === current.mtimeMs && before.ctimeMs === current.ctimeMs, 'KEYSTORE_CHANGED', 'Keystore changed during password replacement. The prepared replacement was not installed.');
            await rename(temporary, file);
            return { file, identityVerified: true };
        }
        catch (error) {
            if (error instanceof ToolError)
                throw error;
            throw new ToolError('KEYSTORE_FILE', 'Encrypted Keystore password replacement did not complete. Preserve the existing file; no secret or raw filesystem error was emitted.');
        }
        finally {
            await staged?.close().catch(() => undefined);
            if (held) {
                await unlink(temporary).catch(() => undefined);
                await held.close().catch(() => undefined);
                await unlink(lock).catch(() => undefined);
            }
        }
    }
}
