// Builds the package into dist: the WebAssembly module of quansium-wasm and the compiled wrapper.
//
// Usage: node scripts/build.mjs [path of a module built before]
//
// Without a path, the module is built with cargo from the repository root.

import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = join(dirname(fileURLToPath(import.meta.url)), '..');
const root = join(here, '..');
const dist = join(here, 'dist');

let module = process.argv[2];
if (!module) {
  execFileSync(
    'cargo',
    ['build', '--locked', '--release', '-p', 'quansium-wasm', '--target', 'wasm32-unknown-unknown'],
    { cwd: root, stdio: 'inherit' },
  );
  const target = process.env.CARGO_TARGET_DIR ?? join(root, 'target');
  module = join(target, 'wasm32-unknown-unknown', 'release', 'quansium_wasm.wasm');
}

rmSync(dist, { recursive: true, force: true });
mkdirSync(dist);
execFileSync(process.execPath, [join(here, 'node_modules', 'typescript', 'bin', 'tsc'), '-p', here], {
  stdio: 'inherit',
});
copyFileSync(module, join(dist, 'core.wasm'));
