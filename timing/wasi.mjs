// Runs a test program built for wasm32-wasip1 in Node.js through its WASI module. Cargo starts it
// as the runner of that target, with the path of the module and the arguments of the test harness:
//
//   CARGO_TARGET_WASM32_WASIP1_RUNNER="node $PWD/timing/wasi.mjs" cargo test --target wasm32-wasip1 ...
//
// The module gets the arguments, the environment and the standard streams, and no access to files.

import { readFile } from 'node:fs/promises';
import { argv, env, exit } from 'node:process';
import { WASI } from 'node:wasi';

const [path, ...args] = argv.slice(2);
if (!path) {
  console.error('usage: node wasi.mjs <module.wasm> [arguments]');
  exit(2);
}

const wasi = new WASI({ version: 'preview1', args: [path, ...args], env, returnOnExit: true });
const module = await WebAssembly.compile(await readFile(path));
const instance = await WebAssembly.instantiate(module, wasi.getImportObject());
exit(wasi.start(instance));
