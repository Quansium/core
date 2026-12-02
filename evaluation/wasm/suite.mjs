// Checks, measures and timing-tests the WebAssembly modules built by build.sh.
//
// Shared by bench.mjs for Node.js and by worker.mjs for browsers. The caller provides the module
// and vector files, a clock in nanoseconds and the number of timing samples.

const POOL = 256;

export const hex = (text) => Uint8Array.from(text.match(/../g) ?? [], (byte) => parseInt(byte, 16));
const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
const sha512 = async (text) =>
  new Uint8Array(await crypto.subtle.digest('SHA-512', new TextEncoder().encode(text)));

// Deterministic input bytes from SHA-512 in counter mode.
async function data(label, index, length) {
  const out = new Uint8Array(length);
  for (let filled = 0, counter = 0; filled < length; counter++) {
    const block = await sha512(`${label}/${index}/${counter}`);
    out.set(block.subarray(0, Math.min(64, length - filled)), filled);
    filled += 64;
  }
  return out;
}

export async function run({ info, module, vectors, now, batchNs = 0, samples = 0, log = () => {} }) {
  async function instantiate(name) {
    const { instance } = await WebAssembly.instantiate(await module(name), {});
    const e = instance.exports;
    const memory = () => new Uint8Array(e.memory.buffer);
    const put = (bytes) => {
      const ptr = e.buffer(Math.max(bytes.length, 1));
      memory().set(bytes, ptr);
      return ptr;
    };
    const get = (ptr, len) => memory().slice(ptr, ptr + len);
    return { e, put, get, alloc: (len) => e.buffer(len) };
  }

  async function acvp(name, parameterSet) {
    const file = await vectors(name);
    return file.testGroups.find((g) => g.parameterSet === parameterSet).tests[0];
  }

  // Median duration of one call in nanoseconds. Where the clock is coarse, as in browsers, each
  // sample times a batch of identical calls that lasts at least batchNs. Calls whose duration
  // depends on the input, such as signing varied messages, are timed one by one.
  function median(fn, runs, single = false) {
    let repeat = 1;
    if (batchNs > 0 && !single) {
      const start = now();
      for (repeat = 0; now() - start < batchNs; repeat++) fn();
    }
    const times = [];
    for (let i = 0; i < runs; i++) {
      const start = now();
      for (let j = 0; j < repeat; j++) fn();
      times.push((now() - start) / repeat);
    }
    times.sort((a, b) => a - b);
    return Math.round(times[Math.floor(times.length / 2)]);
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

  // Before each measurement, outside of the measured region, prepare(class, index) copies the
  // input into fixed buffers, so that every measurement reads from the same addresses.
  async function timing(label, prepare, operation) {
    const classes = [];
    for (let counter = 0; classes.length < samples; counter++) {
      for (const byte of await sha512(`${label}/${counter}`)) {
        for (let bit = 0; bit < 8; bit++) classes.push((byte >> bit) & 1);
      }
    }
    classes.length = samples;
    for (let i = 0; i < samples / 20; i++) {
      prepare(classes[i], i % POOL);
      operation();
    }
    const times = [[], []];
    for (let i = 0; i < samples; i++) {
      prepare(classes[i], i % POOL);
      const start = now();
      operation();
      times[classes[i]].push(now() - start);
    }
    return analyse(times);
  }

  const results = { ...info, modules: {} };

  for (const name of ['ml-dsa', 'fips204', 'libcrux-ml-dsa']) {
    const m = await instantiate(name);
    const kat = await acvp('acvp-ML-DSA-keyGen-FIPS204', 'ML-DSA-65');
    const [pk, sk, sig] = [m.alloc(1952), m.alloc(4032), m.alloc(3309)];
    const seed = m.put(hex(kat.seed));
    m.e.mldsa_keygen(seed, pk, sk);
    const correct = equal(m.get(pk, 1952), hex(kat.pk)) && equal(m.get(sk, 4032), hex(kat.sk));
    const msg = m.put(await data('message', 0, 256));
    const ctx = m.put(new TextEncoder().encode('COMPSIG-MLDSA65-ECDSA-P256-SHA512'));
    const rnd = m.put(await data('rnd', 0, 32));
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
        sign: median(() => m.e.mldsa_sign(sk, messages[counter++ % 256], 256, ctx, 33, benchRnd, sig), 1024, true),
        verify: median(() => m.e.mldsa_verify(pk, messages[0], 256, ctx, 33, verifySig), 200),
      },
    };
    log(name, results.modules[name]);
  }

  for (const name of ['ml-kem', 'fips203', 'libcrux-ml-kem']) {
    const m = await instantiate(name);
    const kat = await acvp('acvp-ML-KEM-keyGen-FIPS203', 'ML-KEM-768');
    const keys = [];
    for (let i = 0; i < POOL; i++) {
      const seed = i === 0 ? [hex(kat.d), hex(kat.z)] : [await data('d', i, 32), await data('z', i, 32)];
      const [ek, dk] = [m.alloc(1184), m.alloc(2400)];
      m.e.mlkem_keygen(m.put(seed[0]), m.put(seed[1]), ek, dk);
      keys.push({ ek, dk });
    }
    const correct = equal(m.get(keys[0].ek, 1184), hex(kat.ek)) && equal(m.get(keys[0].dk, 2400), hex(kat.dk));
    const { ek, dk } = keys[0];
    const k1 = m.alloc(32);
    const k2 = m.alloc(32);
    const encaps = async (label) => {
      const ciphertexts = [];
      for (let i = 0; i < POOL; i++) {
        const c = m.alloc(1088);
        m.e.mlkem_encaps(ek, m.put(await data(label, i, 32)), c, k1);
        ciphertexts.push(c);
      }
      return ciphertexts;
    };
    const valid = await encaps('m');
    const otherValid = await encaps('m2');
    m.e.mlkem_encaps(ek, m.put(await data('m', 0, 32)), m.alloc(1088), k1);
    m.e.mlkem_decaps(dk, valid[0], k2);
    const roundTrip = equal(m.get(k1, 32), m.get(k2, 32));
    const validBytes = valid.map((ptr) => m.get(ptr, 1088));
    const otherBytes = otherValid.map((ptr) => m.get(ptr, 1088));
    const randomBytes = [];
    for (let i = 0; i < POOL; i++) randomBytes.push(await data('c', i, 1088));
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
    const d = m.put(await data('d', 0, 32));
    const z = m.put(await data('z', 0, 32));
    const mm = m.put(await data('m', 0, 32));
    const c = m.alloc(1088);
    const [scratchEk, scratchDk] = [m.alloc(1184), m.alloc(2400)];
    results.modules[name] = {
      known_answer_and_round_trip: correct && roundTrip,
      median_ns: {
        keygen: median(() => m.e.mlkem_keygen(d, z, scratchEk, scratchDk), 2000),
        encaps: median(() => m.e.mlkem_encaps(ek, mm, c, k1), 2000),
        decaps: median(() => m.e.mlkem_decaps(dk, valid[0], k2), 2000),
      },
    };
    if (samples > 0) {
      results.modules[name].timing = {
        control_one_pool: await timing('control one', (_, i) => (loadKey(keyBytes), loadCt(validBytes[i])), decaps),
        control_two_valid_pools: await timing('control two', (cl, i) => (loadKey(keyBytes), loadCt(cl ? otherBytes[i] : validBytes[i])), decaps),
        valid_or_random_ciphertext: await timing('valid random', (cl, i) => (loadKey(keyBytes), loadCt(cl ? randomBytes[i] : validBytes[i])), decaps),
        fixed_or_random_secret: await timing('secret', (cl, i) => (loadKey(cl ? varied[i] : keyBytes), loadCt(randomBytes[i])), decaps),
      };
    }
    log(name, results.modules[name]);
  }

  for (const name of ['slh-dsa', 'fips205']) {
    const m = await instantiate(name);
    const kat = await acvp('acvp-SLH-DSA-keyGen-FIPS205', 'SLH-DSA-SHA2-192s');
    const [pk, sk, sig] = [m.alloc(48), m.alloc(96), m.alloc(16224)];
    const seeds = m.put(Uint8Array.from([...hex(kat.skSeed), ...hex(kat.skPrf), ...hex(kat.pkSeed)]));
    m.e.slhdsa_keygen(seeds, pk, sk);
    const correct = equal(m.get(pk, 48), hex(kat.pk)) && equal(m.get(sk, 96), hex(kat.sk));
    const msg = m.put(await data('message', 0, 64));
    const signs = m.e.slhdsa_sign(sk, msg, 64, sig) === 1;
    const verifies = m.e.slhdsa_verify(pk, msg, 64, sig) === 1;
    results.modules[name] = {
      known_answer_and_round_trip: correct && signs && verifies,
      median_ns: {
        sign: median(() => m.e.slhdsa_sign(sk, msg, 64, sig), 5),
        verify: median(() => m.e.slhdsa_verify(pk, msg, 64, sig), 50),
      },
    };
    log(name, results.modules[name]);
  }

  {
    const m = await instantiate('symmetric');
    const password = new TextEncoder().encode('correct horse battery staple');
    const [passwordPtr, salt, out] = [m.put(password), m.put(await data('salt', 0, 16)), m.alloc(32)];
    const ok = m.e.vault_key(passwordPtr, password.length, salt, out) === 1;
    results.modules.symmetric = {
      vault_key_works: ok,
      median_ns: {
        argon2id_64mib_3_passes_4_lanes: median(() => m.e.vault_key(passwordPtr, password.length, salt, out), 5),
      },
    };
    log('symmetric', results.modules.symmetric);
  }

  return results;
}

// Names of modules whose known answer, round trip or vault key check failed.
export const failures = (results) =>
  Object.entries(results.modules)
    .filter(([, r]) => r.known_answer_and_round_trip === false || r.vault_key_works === false)
    .map(([name]) => name);
