#!/usr/bin/env node
const major = Number(process.versions.node.split('.')[0]);
const minor = Number(process.versions.node.split('.')[1]);
if (major !== 22 || minor < 13) {
  console.log(JSON.stringify({ status: 'failed', error: { code: 'RUNTIME', message: 'Use Node.js 22.x, >=22.13.0. Other runtimes have not been validated.' } }));
  process.exitCode = 1;
} else {
  await import('../dist/cli.js');
}
