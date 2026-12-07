// Runs the tests of suite.mjs in Node.js with `npm test` after `npm run build`.

import { readFile } from 'node:fs/promises';
import { describe, it } from 'node:test';

import { shared, tests } from './suite.mjs';

const wasmUrl = new URL('../dist/core.wasm', import.meta.url);
const env = { core: await shared(), wasmUrl, wasmBytes: () => readFile(wasmUrl) };

describe(`Core in Node.js ${process.version}`, () => {
  for (const [name, run] of tests) it(name, () => run(env));
});
