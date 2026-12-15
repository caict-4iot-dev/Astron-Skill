import { createRequire } from 'node:module';
import { Script } from 'node:vm';
import { assert, json, object, text } from './core.js';

const require = createRequire(import.meta.url);

export function checkJavaScript(source: string): unknown {
  text(source, 'source');
  // Parse only. Never execute untrusted contract source on the host.
  try { new Script(source, { filename: 'contract.js' }); }
  catch { return { validSyntax: false, executionTested: false }; }
  return { validSyntax: true, executionTested: false, warning: 'Host syntax validation is not an Astron VM compatibility, security or business-logic test.' };
}

export function compileSolidity(input: unknown): unknown {
  const value = object(input);
  assert(value.language === 'Solidity', 'COMPILER', 'Only Solidity Standard JSON input is accepted.');
  const files = object(value.sources);
  assert(Object.keys(files).length > 0, 'COMPILER', 'Provide at least one source.');
  for (const source of Object.values(files)) {
    const entry = object(source);
    text(entry.content, 'source.content');
    assert(Object.keys(entry).every((key) => key === 'content'), 'COMPILER', 'Sources must be inline content; remote and filesystem imports are disabled.');
  }
  const compiler = require('@bifproject/solc-bif') as { version(): string; compile(input: string, callbacks: unknown): string };
  const output = object(JSON.parse(compiler.compile(json.stringify(value), { import: () => ({ error: 'External imports disabled. Supply all source content explicitly.' }) })));
  const errors = Array.isArray(output.errors) ? output.errors as Record<string, unknown>[] : [];
  return { compiler: compiler.version(), target: 'astron', compiled: !errors.some((error) => error.severity === 'error'), deploymentTested: false, output };
}
