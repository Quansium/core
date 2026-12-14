// Measures the success criteria of the Core requirements in Chromium, Firefox and WebKit through
// Playwright, on the reference device of decision 0076 booted into Windows.
//
// Usage: node bench/criteria.mjs [samples] [output.json]
//
// The page signs and verifies user operations with the built package in dist. The server sends the
// headers of cross-origin isolation, so performance.now() has its finest resolution in every browser.
// The compressed sizes of the module are measured here.

import { readFile, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { cpus, release, totalmem, version } from 'node:os';
import { extname, join, normalize, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { brotliCompressSync, constants, gzipSync } from 'node:zlib';

import { chromium, firefox, webkit } from 'playwright';

const samples = Number(process.argv[2] ?? 1000);
const output = process.argv[3];
const root = fileURLToPath(new URL('..', import.meta.url));
const types = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.wasm': 'application/wasm',
};

const server = createServer(async (request, response) => {
  const path = normalize(join(root, decodeURIComponent(new URL(request.url, 'http://x').pathname)));
  const allowed = [join(root, 'dist') + sep, join(root, 'bench') + sep].some((dir) => path.startsWith(dir));
  const type = types[extname(path)];
  if (!allowed || !type) {
    response.writeHead(404).end();
    return;
  }
  try {
    const body = await readFile(path);
    response
      .writeHead(200, {
        'content-type': type,
        'cross-origin-opener-policy': 'same-origin',
        'cross-origin-embedder-policy': 'require-corp',
      })
      .end(body);
  } catch {
    response.writeHead(404).end();
  }
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const url = `http://127.0.0.1:${server.address().port}/bench/criteria.html?samples=${samples}`;

const wasm = await readFile(join(root, 'dist', 'core.wasm'));
const results = {
  device: {
    processor: cpus()[0].model.trim(),
    threads: cpus().length,
    memory_gib: Math.round(totalmem() / 2 ** 30),
    os: `${version()} ${release()}`,
    node: process.version,
  },
  module: {
    bytes: wasm.length,
    gzip_bytes: gzipSync(wasm, { level: 9 }).length,
    brotli_bytes: brotliCompressSync(wasm, {
      params: { [constants.BROTLI_PARAM_QUALITY]: 11, [constants.BROTLI_PARAM_SIZE_HINT]: wasm.length },
    }).length,
  },
  browsers: {},
};
console.log(`module: ${results.module.bytes} bytes, ${results.module.gzip_bytes} with gzip, ${results.module.brotli_bytes} with brotli`);

let failed = 0;
try {
  for (const [name, engine] of Object.entries({ chromium, firefox, webkit })) {
    const browser = await engine.launch();
    try {
      const page = await browser.newPage();
      await page.goto(url);
      await page.waitForFunction(() => window.results !== undefined, null, { timeout: 900_000 });
      const result = await page.evaluate(() => window.results);
      results.browsers[name] = { version: browser.version(), ...result };
      if (result.error) {
        console.log(`${name}: ${result.error}`);
        failed += 1;
      } else {
        const { signing: s, verification: v } = result;
        console.log(
          `${name} ${browser.version()}: signing p50 ${s.p50_ms} p95 ${s.p95_ms} ms, ` +
            `verification p50 ${v.p50_ms} p95 ${v.p95_ms} ms, isolated ${result.cross_origin_isolated}`,
        );
      }
    } finally {
      await browser.close();
    }
  }
} finally {
  server.close();
}
if (output) await writeFile(output, JSON.stringify(results, null, 2) + '\n');
process.exitCode = failed ? 1 : 0;
