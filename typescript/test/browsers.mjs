// Runs the tests of suite.mjs in Chromium, Firefox and WebKit through Playwright.
//
// Usage: node test/browsers.mjs [chromium] [firefox] [webkit]
//
// The package directory is served on a local port, so the module is loaded as an application loads it. The
// test vectors of core/vectors are served under /vectors.

import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { extname, join, normalize, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

import { chromium, firefox, webkit } from 'playwright';

const root = fileURLToPath(new URL('..', import.meta.url));
const vectors = fileURLToPath(new URL('../../vectors/', import.meta.url));
const types = {
  '.html': 'text/html; charset=utf-8',
  '.json': 'application/json',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.wasm': 'application/wasm',
};

const server = createServer(async (request, response) => {
  const pathname = decodeURIComponent(new URL(request.url, 'http://x').pathname);
  const path = pathname.startsWith('/vectors/')
    ? normalize(join(vectors, pathname.slice('/vectors/'.length)))
    : normalize(join(root, pathname));
  const allowed = [join(root, 'dist') + sep, join(root, 'test') + sep, normalize(vectors)].some((dir) =>
    path.startsWith(dir),
  );
  const type = types[extname(path)];
  if (!allowed || !type) {
    response.writeHead(404).end();
    return;
  }
  try {
    const body = await readFile(path);
    response.writeHead(200, { 'content-type': type }).end(body);
  } catch {
    response.writeHead(404).end();
  }
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const url = `http://127.0.0.1:${server.address().port}/test/browser.html`;

const engines = { chromium, firefox, webkit };
const names = process.argv.slice(2).length ? process.argv.slice(2) : Object.keys(engines);
let failed = 0;
try {
  for (const name of names) {
    const engine = engines[name];
    if (!engine) throw new Error(`unknown browser ${name}`);
    const browser = await engine.launch();
    try {
      const page = await browser.newPage();
      const errors = [];
      page.on('pageerror', (error) => errors.push(String(error)));
      await page.goto(url);
      await page.waitForFunction(() => window.results !== undefined, null, { timeout: 300_000 });
      const results = await page.evaluate(() => window.results);
      console.log(`${name} ${browser.version()}`);
      for (const result of results) {
        console.log(`  ${result.ok ? 'ok' : 'FAILED'} ${result.name}${result.ok ? ` (${result.ms} ms)` : ''}`);
        if (!result.ok) {
          console.log(`    ${result.error}`);
          failed += 1;
        }
      }
      for (const error of errors) {
        console.log(`  page error: ${error}`);
        failed += 1;
      }
    } finally {
      await browser.close();
    }
  }
} finally {
  server.close();
}
process.exitCode = failed ? 1 : 0;
