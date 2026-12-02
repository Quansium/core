// Checks, measures and timing-tests the WebAssembly modules built by build.sh in Node.js.
//
// Usage: node bench.mjs [timing samples] [output.json]

import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { failures, run } from './suite.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const output = process.argv[3];
const origin = process.hrtime.bigint();

const results = await run({
  info: { engine: `Node.js ${process.version}, V8 ${process.versions.v8}` },
  module: (name) => readFileSync(join(here, 'artifacts', `${name}.wasm`)),
  vectors: (name) => JSON.parse(readFileSync(join(here, '..', 'vectors', 'cache', `${name}.json`), 'utf8')),
  now: () => Number(process.hrtime.bigint() - origin),
  samples: Number(process.argv[2] ?? 200000),
  log: (name, result) => console.log(name, JSON.stringify(result)),
});

if (output) writeFileSync(output, JSON.stringify(results, null, 2) + '\n');

const failed = failures(results);
for (const name of failed) console.error(`${name}: known answer or round trip failed`);
process.exitCode = failed.length ? 1 : 0;
