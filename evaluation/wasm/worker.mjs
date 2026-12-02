// Runs the checks and speed measurements of suite.mjs in a browser worker as soon as it is
// loaded. Timing tests are not run, because browsers coarsen performance.now() to protect
// against side channels.

import { run } from './suite.mjs';

// Browser name and version only, so that the results carry no other details of the system.
function engine() {
  const agent = navigator.userAgent;
  const firefox = agent.match(/Firefox\/([\d.]+)/);
  const chromium = agent.match(/Chrome\/([\d.]+)/);
  const safari = agent.match(/Version\/([\d.]+).*Safari/);
  if (firefox) return `Firefox ${firefox[1]}`;
  if (chromium) return `Chromium ${chromium[1]}`;
  if (safari) return `Safari ${safari[1]}`;
  return 'Unknown';
}

async function fetched(path) {
  const response = await fetch(path);
  if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
  return response;
}

try {
  const results = await run({
    info: { engine: engine(), cross_origin_isolated: crossOriginIsolated },
    module: async (name) => (await fetched(`artifacts/${name}.wasm`)).arrayBuffer(),
    vectors: async (name) => (await fetched(`../vectors/cache/${name}.json`)).json(),
    now: () => performance.now() * 1e6,
    batchNs: 1e6,
    log: (name) => postMessage({ progress: name }),
  });
  postMessage({ results });
} catch (error) {
  postMessage({ error: String(error) });
}
