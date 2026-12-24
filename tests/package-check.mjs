import { spawnSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import assert from 'node:assert/strict';

function checkUrls(file, content) {
  const documentation = file.endsWith('.md') || file === 'references/sources.json';
  for (const [text] of content.matchAll(/\b(?:https?|wss?):\/\/[^\s"'`<>)]*/giu)) {
    const url = URL.parse(text);
    const citation = documentation && ['https://bop-docs.bitfactory.cn', 'https://www.npmjs.com'].includes(url?.origin);
    const repo = documentation && url?.origin === 'https://github.com' && (url.pathname === '/caict-4iot-dev/Astron-Skill' || url.pathname.startsWith('/caict-4iot-dev/Astron-Skill/'));
    assert.ok(url && !url.username && !url.password && (url.hostname.endsWith('.invalid') || citation || repo), `Unexpected URL in ${file}`);
  }
}

assert.throws(() => checkUrls('config.example.json', 'https://api.example.org'), /Unexpected URL/);
assert.throws(() => checkUrls('dist/cli.js', 'wss://events.example.org'), /Unexpected URL/);
assert.throws(() => checkUrls('SKILL.md', 'https://demo.invalid.example.org'), /Unexpected URL/);

const npmCli = process.env.npm_execpath;
assert.ok(npmCli, 'Run through npm run check:package.');
const child = spawnSync(process.execPath, [npmCli, 'pack', '--dry-run', '--json', '--ignore-scripts'], { encoding: 'utf8' });
assert.equal(child.status, 0, child.stderr);
const [pack] = JSON.parse(child.stdout);
const files = pack.files.map((file) => file.path);
const releaseDocs = ['LICENSE', 'CHANGELOG.md', 'SECURITY.md', 'THIRD-PARTY.md', 'CONTRIBUTING.md'];
for (const file of files) {
  if (!releaseDocs.includes(file)) assert.match(file, /^(?:SKILL\.md|README\.md|package\.json|package-lock\.json|config\.example\.json|references\/(?:[^/]+\.md|sources\.json|profiles\.example\.json)|scripts\/(?:astron\.mjs|state-acl\.ps1)|dist\/[^/]+\.(?:js|d\.ts))$/u, `Unexpected packaged file: ${file}`);
  const content = await readFile(file, 'utf8');
  if (releaseDocs.includes(file)) assert.ok(content.trim());
  if (!['package-lock.json', 'package.json', 'LICENSE'].includes(file)) checkUrls(file, content);
  assert.ok(!/(?:[A-Z]:[\\/]+(?:Work|Users)[\\/]|\/(?:home|Users)\/[^/\s]+\/)/iu.test(content), `Local material path leaked into ${file}`);
  assert.ok(!/\bpri[1-9A-HJ-NP-Za-km-z]{45,}\b/u.test(content), `Possible private key in ${file}`);
  assert.ok(!/(?:bif-mainnet|bif-testnet|astron-mainnet|astron-testnet)\.bitfactory\.cn/u.test(content), `Example endpoint leaked into ${file}`);
  assert.ok(!content.includes('SECRET_CANARY'), `Fixture secret leaked into ${file}`);
}
for (const name of releaseDocs) assert.ok(files.includes(name), `Missing ${name}`);
const index = JSON.parse(await readFile('references/sources.json', 'utf8'));
const pages = new Set(index.sources.flatMap((source) => source.files));
for (const file of files) if (file.startsWith('references/') && file.endsWith('.md')) assert.ok(pages.has(file.slice('references/'.length)), `Unindexed reference ${file}`);
for (const page of pages) assert.ok(files.includes(`references/${page}`), `Missing reference ${page}`);
for (const required of ['SKILL.md', 'README.md', 'config.example.json', 'references/sources.json', 'references/profiles.example.json', 'scripts/astron.mjs', 'scripts/state-acl.ps1', 'dist/cli.js']) assert.ok(files.includes(required), `Missing ${required}`);
console.log(JSON.stringify({ status: 'ok', files: files.length, bytes: pack.unpackedSize, checks: ['file allowlist', 'no local source paths', 'no sample node endpoints', 'no test secrets'] }));
