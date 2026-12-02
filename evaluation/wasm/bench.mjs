// Checks, measures and timing-tests the WebAssembly modules built by build.sh.
//
// Usage: node bench.mjs [timing samples] [output.json]

import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const samples = Number(process.argv[2] ?? 200000);
const output = process.argv[3];
const cache = join(here, '..', 'vectors', 'cache');
const POOL = 256;

const hex = (text) => Uint8Array.from(Buffer.from(text, 'hex'));
const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

function data(label, index, length) {
  const out = new Uint8Array(length);
  for (let filled = 0, counter = 0; filled < length; counter++) {
    const block = createHash('sha512').update(`${label}/${index}/${counter}`).digest();
    out.set(block.subarray(0, Math.min(64, length - filled)), filled);
    filled += 64;
  }
  return out;
}

function acvp(name, parameterSet) {
  const file = JSON.parse(readFileSync(join(cache, `${name}.json`), 'utf8'));
  return file.testGroups.find((g) => g.parameterSet === parameterSet).tests[0];
}

async function load(name) {
  const bytes = readFileSync(join(here, 'artifacts', `${name}.wasm`));
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const e = instance.exports;
  const memory = () => new Uint8Array(e.memory.buffer);
  const put = (bytes) => {
    const ptr = e.buffer(Math.max(bytes.length, 1));
    memory().set(bytes, ptr);
    return ptr;
  };
  const get = (ptr, len) => memory().slice(ptr, ptr + len);
  return { e, put, get, alloc: (len) => e.buffer(len), size: bytes.length };
}

function median(fn, runs) {
  const times = [];
  for (let i = 0; i < runs; i++) {
    const start = process.hrtime.bigint();
    fn();
    times.push(Number(process.hrtime.bigint() - start));
  }
  times.sort((a, b) => a - b);
  return times[Math.floor(times.length / 2)];
}

// Welch t-test on the full sample and on samples cropped at percentiles, as in src/timing.rs.
function analyse(times) {
  const pooled = [...times[0], ...times[1]].sort((a, b) => a - b);
  const welch = (a, b) => {
    if (a.length < 2 || b.length < 2) return 0;
    const mean = (x) => x.reduce((s, v) => s + v, 0) / x.length;
    const variance = (x, m) => x.reduce((s, v) => s + (v - m) ** 2, 0) / (x.length - 1);
    const [ma, mb] = [mean(a), mean(b)];
    const d = Math.sqrt(variance(a, ma) / a.length + variance(b, mb) / b.length);
    return d > 0 ? (ma - mb) / d : 0;
  };
  let maxT = 0;
  for (const percentile of [100, 99, 95, 90, 75, 50]) {
    const limit = pooled[Math.min(pooled.length - 1, Math.floor((pooled.length * percentile) / 100))];
    const t = welch(times[0].filter((x) => x <= limit), times[1].filter((x) => x <= limit));
    maxT = Math.max(maxT, Math.abs(t));
  }
  const med = (x) => [...x].sort((a, b) => a - b)[Math.floor(x.length / 2)];
  return { samples, max_t: Math.round(maxT * 100) / 100, median_ns: [med(times[0]), med(times[1])], leak_suspected: maxT > 4.5 };
}

// Before each measurement, outside of the measured region, load(class, index) copies the input
// into fixed buffers, so that every measurement reads from the same addresses.
function timing(label, load, run) {
  const classes = [];
  for (let counter = 0; classes.length < samples; counter++) {
    for (const byte of createHash('sha512').update(`${label}/${counter}`).digest()) {
      for (let bit = 0; bit < 8; bit++) classes.push((byte >> bit) & 1);
    }
  }
  classes.length = samples;
  for (let i = 0; i < samples / 20; i++) {
    load(classes[i], i % POOL);
    run();
  }
  const times = [[], []];
  for (let i = 0; i < samples; i++) {
    load(classes[i], i % POOL);
    const start = process.hrtime.bigint();
    run();
    times[classes[i]].push(Number(process.hrtime.bigint() - start));
  }
  return analyse(times);
}

const results = { engine: `Node.js ${process.version}, V8 ${process.versions.v8}`, modules: {} };

for (const name of ['ml-dsa', 'fips204', 'libcrux-ml-dsa']) {
  const m = await load(name);
  const kat = acvp('acvp-ML-DSA-keyGen-FIPS204', 'ML-DSA-65');
  const [pk, sk, sig] = [m.alloc(1952), m.alloc(4032), m.alloc(3309)];
  const seed = m.put(hex(kat.seed));
  m.e.mldsa_keygen(seed, pk, sk);
  const correct = equal(m.get(pk, 1952), hex(kat.pk)) && equal(m.get(sk, 4032), hex(kat.sk));
  const msg = m.put(data('message', 0, 256));
  const ctx = m.put(new TextEncoder().encode('COMPSIG-MLDSA65-ECDSA-P256-SHA512'));
  const rnd = m.put(data('rnd', 0, 32));
  const signs = m.e.mldsa_sign(sk, msg, 256, ctx, 33, rnd, sig) === 1;
  const verifies = m.e.mldsa_verify(pk, msg, 256, ctx, 33, sig) === 1;
  // Same key, messages and randomness as src/bin/speed.rs. The number of attempts of the signing
  // loop depends on the message, so the median is taken over 256 different messages.
  const [benchSeed, benchRnd] = [m.put(new Uint8Array(32).fill(1)), m.put(new Uint8Array(32).fill(2))];
  m.e.mldsa_keygen(benchSeed, pk, sk);
  const messages = Array.from({ length: 256 }, (_, i) => {
    const bytes = new Uint8Array(256).fill(0x5a);
    bytes[0] = (i + 1) % 256;
    return m.put(bytes);
  });
  const verifySig = m.alloc(3309);
  m.e.mldsa_sign(sk, messages[0], 256, ctx, 33, benchRnd, verifySig);
  let counter = 0;
  results.modules[name] = {
    known_answer_and_round_trip: correct && signs && verifies,
    median_ns: {
      keygen: median(() => m.e.mldsa_keygen(benchSeed, pk, sk), 200),
      sign: median(() => m.e.mldsa_sign(sk, messages[counter++ % 256], 256, ctx, 33, benchRnd, sig), 1024),
      verify: median(() => m.e.mldsa_verify(pk, messages[0], 256, ctx, 33, verifySig), 200),
    },
  };
  console.log(name, JSON.stringify(results.modules[name]));
}

for (const name of ['ml-kem', 'fips203', 'libcrux-ml-kem']) {
  const m = await load(name);
  const kat = acvp('acvp-ML-KEM-keyGen-FIPS203', 'ML-KEM-768');
  const keys = [];
  for (let i = 0; i < POOL; i++) {
    const seed = i === 0 ? [hex(kat.d), hex(kat.z)] : [data('d', i, 32), data('z', i, 32)];
    const [ek, dk] = [m.alloc(1184), m.alloc(2400)];
    m.e.mlkem_keygen(m.put(seed[0]), m.put(seed[1]), ek, dk);
    keys.push({ ek, dk });
  }
  const correct = equal(m.get(keys[0].ek, 1184), hex(kat.ek)) && equal(m.get(keys[0].dk, 2400), hex(kat.dk));
  const { ek, dk } = keys[0];
  const k1 = m.alloc(32);
  const k2 = m.alloc(32);
  const encaps = (label) =>
    Array.from({ length: POOL }, (_, i) => {
      const c = m.alloc(1088);
      m.e.mlkem_encaps(ek, m.put(data(label, i, 32)), c, k1);
      return c;
    });
  const valid = encaps('m');
  const otherValid = encaps('m2');
  m.e.mlkem_encaps(ek, m.put(data('m', 0, 32)), m.alloc(1088), k1);
  m.e.mlkem_decaps(dk, valid[0], k2);
  const roundTrip = equal(m.get(k1, 32), m.get(k2, 32));
  const validBytes = valid.map((ptr) => m.get(ptr, 1088));
  const otherBytes = otherValid.map((ptr) => m.get(ptr, 1088));
  const randomBytes = Array.from({ length: POOL }, (_, i) => data('c', i, 1088));
  const keyBytes = m.get(dk, 2400);
  const varied = keys.map((key) => {
    const bytes = m.get(dk, 2400);
    bytes.set(m.get(key.dk, 1152), 0);
    return bytes;
  });
  const [keySlot, ctSlot] = [m.put(keyBytes), m.alloc(1088)];
  const loadCt = (bytes) => new Uint8Array(m.e.memory.buffer).set(bytes, ctSlot);
  const loadKey = (bytes) => new Uint8Array(m.e.memory.buffer).set(bytes, keySlot);
  const decaps = () => m.e.mlkem_decaps(keySlot, ctSlot, k2);
  const d = m.put(data('d', 0, 32));
  const z = m.put(data('z', 0, 32));
  const mm = m.put(data('m', 0, 32));
  const c = m.alloc(1088);
  const [scratchEk, scratchDk] = [m.alloc(1184), m.alloc(2400)];
  results.modules[name] = {
    known_answer_and_round_trip: correct && roundTrip,
    median_ns: {
      keygen: median(() => m.e.mlkem_keygen(d, z, scratchEk, scratchDk), 2000),
      encaps: median(() => m.e.mlkem_encaps(ek, mm, c, k1), 2000),
      decaps: median(() => m.e.mlkem_decaps(dk, valid[0], k2), 2000),
    },
    timing: {
      control_one_pool: timing('control one', (_, i) => (loadKey(keyBytes), loadCt(validBytes[i])), decaps),
      control_two_valid_pools: timing('control two', (cl, i) => (loadKey(keyBytes), loadCt(cl ? otherBytes[i] : validBytes[i])), decaps),
      valid_or_random_ciphertext: timing('valid random', (cl, i) => (loadKey(keyBytes), loadCt(cl ? randomBytes[i] : validBytes[i])), decaps),
      fixed_or_random_secret: timing('secret', (cl, i) => (loadKey(cl ? varied[i] : keyBytes), loadCt(randomBytes[i])), decaps),
    },
  };
  console.log(name, JSON.stringify(results.modules[name]));
}

for (const name of ['slh-dsa', 'fips205']) {
  const m = await load(name);
  const kat = acvp('acvp-SLH-DSA-keyGen-FIPS205', 'SLH-DSA-SHA2-192s');
  const [pk, sk, sig] = [m.alloc(48), m.alloc(96), m.alloc(16224)];
  const seeds = m.put(Uint8Array.from([...hex(kat.skSeed), ...hex(kat.skPrf), ...hex(kat.pkSeed)]));
  m.e.slhdsa_keygen(seeds, pk, sk);
  const correct = equal(m.get(pk, 48), hex(kat.pk)) && equal(m.get(sk, 96), hex(kat.sk));
  const msg = m.put(data('message', 0, 64));
  const signs = m.e.slhdsa_sign(sk, msg, 64, sig) === 1;
  const verifies = m.e.slhdsa_verify(pk, msg, 64, sig) === 1;
  results.modules[name] = {
    known_answer_and_round_trip: correct && signs && verifies,
    median_ns: {
      sign: median(() => m.e.slhdsa_sign(sk, msg, 64, sig), 5),
      verify: median(() => m.e.slhdsa_verify(pk, msg, 64, sig), 50),
    },
  };
  console.log(name, JSON.stringify(results.modules[name]));
}

{
  const m = await load('symmetric');
  const password = new TextEncoder().encode('correct horse battery staple');
  const [passwordPtr, salt, out] = [m.put(password), m.put(data('salt', 0, 16)), m.alloc(32)];
  const ok = m.e.vault_key(passwordPtr, password.length, salt, out) === 1;
  results.modules.symmetric = {
    vault_key_works: ok,
    median_ns: {
      argon2id_64mib_3_passes_4_lanes: median(() => m.e.vault_key(passwordPtr, password.length, salt, out), 5),
    },
  };
  console.log('symmetric', JSON.stringify(results.modules.symmetric));
}

if (output) writeFileSync(output, JSON.stringify(results, null, 2) + '\n');

const failed = Object.entries(results.modules).filter(
  ([, r]) => r.known_answer_and_round_trip === false || r.vault_key_works === false,
);
for (const [name] of failed) console.error(`${name}: known answer or round trip failed`);
process.exitCode = failed.length ? 1 : 0;
