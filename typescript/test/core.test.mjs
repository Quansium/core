// Runs the tests of suite.mjs in Node.js with `npm test` after `npm run build`.

import { readFile } from 'node:fs/promises';
import { describe, it } from 'node:test';

import { shared, tests } from './suite.mjs';

const wasmUrl = new URL('../dist/core.wasm', import.meta.url);
const env = {
  core: await shared(),
  wasmUrl,
  wasmBytes: () => readFile(wasmUrl),
  vectors: async (name) => JSON.parse(await readFile(new URL(`../../vectors/${name}-v1.json`, import.meta.url), 'utf8')),
};

describe(`Core in Node.js ${process.version}`, () => {
  for (const [name, run] of tests) it(name, () => run(env));
});
