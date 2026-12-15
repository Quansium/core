// After every operation with secrets, the memory of the module holds no copy of them (CORE-102).
//
// The whole linear memory is searched for the secrets, the keys derived from them and the random values of the
// signatures, all computed here with node:crypto. The part of the stack below the export is also compared with
// a marker: every byte that the operation changed must be zero.

import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { Core, CoreError } from '../dist/index.js';

const MODULE = new WebAssembly.Module(readFileSync(new URL('../dist/core.wasm', import.meta.url)));

const utf8 = (text) => new TextEncoder().encode(text);

/** The linker places the stack in the first MiB, and it grows down. */
const STACK = 0x10_0000;
/** Frames of the export itself, which hold pointers and lengths. */
const OWN_FRAMES = 512;
const MARKER = 0xa7;
/** Length of the parts that are searched for. */
const PART = 8;

const CHAIN = 99_801n;
const ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const BACKUP =
  'cactus absurd avoid scissors anxiety gather lottery category door army half long cage bachelor another expect people blade school educate curtain scrub monitor lamp hire';
const RECOVERY =
  'cactus absurd avoid scissors anxiety gather lottery category door army half long cage bachelor another expect people blade school educate curtain scrub monitor latin pigeon';
/** The start of both phrases. Parts of words of eight letters are in the word list of the module as well. */
const PHRASE = utf8('cactus absurd avoid');
/** The secret of both phrases. */
const SECRET = Uint8Array.from({ length: 32 }, (_, i) => i);
const ACCOUNT = new Uint8Array(20).fill(0x11);

const integer = (bytes) => BigInt(`0x${Buffer.from(bytes).toString('hex')}`);
const bytes32 = (value) => Buffer.from(value.toString(16).padStart(64, '0'), 'hex');
const u64 = (value) => {
  const out = Buffer.alloc(8);
  out.writeBigUInt64BE(value);
  return out;
};
const hkdf = (salt, info, length) => new Uint8Array(crypto.hkdfSync('sha512', SECRET, utf8(salt), info, length));
const scalar = (bytes) => (integer(bytes) % (ORDER - 1n)) + 1n;

function inverse(value) {
  let [a, b, x, y] = [value % ORDER, ORDER, 1n, 0n];
  while (b !== 0n) {
    const q = a / b;
    [a, b, x, y] = [b, a - q * b, y, x - q * y];
  }
  return ((x % ORDER) + ORDER) % ORDER;
}

/** One instance with a marked stack and a record of its random values. */
class Instance {
  random = [];
  #frame = [];

  constructor() {
    const { exports } = new WebAssembly.Instance(MODULE, {
      quansium: {
        random_fill: (ptr, len) => {
          this.random.push(crypto.getRandomValues(this.#view(ptr, len)).slice());
          return 0;
        },
      },
    });
    this.x = exports;
    this.#view(0, STACK - OWN_FRAMES).fill(MARKER);
  }

  #view(ptr, len) {
    return new Uint8Array(this.x.memory.buffer, ptr, len);
  }

  out(len) {
    const ptr = this.x.alloc(len);
    this.#frame.push([ptr, len]);
    return ptr;
  }

  input(bytes) {
    const ptr = this.out(bytes.length);
    this.#view(ptr, bytes.length).set(bytes);
    return ptr;
  }

  read(ptr, len) {
    return this.#view(ptr, len).slice();
  }

  number(ptr) {
    return new DataView(this.x.memory.buffer).getUint32(ptr, true);
  }

  restore() {
    const phrase = utf8(BACKUP);
    const handle = this.out(4);
    assert.equal(this.x.session_restore(this.input(phrase), phrase.length, handle), 0);
    const value = this.number(handle);
    this.release();
    return value;
  }

  release() {
    for (const [ptr, len] of this.#frame) this.x.free(ptr, len);
    this.#frame = [];
  }

  /** Parts of `secrets` in the memory, in the order of their bytes and reversed as in the limbs of integers. */
  find(secrets) {
    const memory = Buffer.from(this.x.memory.buffer);
    const found = [];
    for (const [name, secret] of Object.entries(secrets)) {
      for (const bytes of [Buffer.from(secret), Buffer.from(secret).reverse()]) {
        for (let at = 0; at + PART <= bytes.length; at++) {
          if (memory.includes(bytes.subarray(at, at + PART))) {
            found.push(name);
            break;
          }
        }
      }
    }
    return found;
  }

  /** Releases the buffers and the sessions and checks the memory. */
  finish(secrets) {
    this.release();
    assert.equal(this.x.session_close_all(), 0);
    assert.deepEqual(this.find(secrets), []);
    const stack = this.#view(0, STACK - OWN_FRAMES);
    assert.equal(
      stack.findIndex((byte) => byte !== MARKER && byte !== 0),
      -1,
      'the stack was not erased',
    );
    assert.ok(stack.includes(MARKER), 'the stack was used completely');
  }
}

const info = (algorithm) => Buffer.concat([Buffer.from([1, 1, algorithm]), u64(CHAIN), Buffer.alloc(8)]);
const XI = hkdf('QUANSIUM-DRV-1', info(1), 32);
const P256_INPUT = hkdf('QUANSIUM-DRV-1', info(2), 48);
const D = scalar(P256_INPUT);
// rho (public), rho' and K of ML-DSA.KeyGen_internal, FIPS 204, Algorithm 6.
const EXPANDED = crypto.createHash('shake256', { outputLength: 128 }).update(XI).update(Buffer.from([6, 5])).digest();
const KEYS = {
  master: SECRET,
  'pseudorandom key': crypto.createHmac('sha512', 'QUANSIUM-DRV-1').update(SECRET).digest(),
  'ML-DSA seed': XI,
  'ML-DSA rho prime': EXPANDED.subarray(32, 96),
  'ML-DSA K': EXPANDED.subarray(96),
  'P-256 input': P256_INPUT,
  'P-256 private key': bytes32(D),
};
const SEEDS = hkdf('QUANSIUM-RKG-1', Buffer.from([1, 3]), 72);
const RECOVERY_KEYS = {
  recovery: SECRET,
  phrase: PHRASE,
  'pseudorandom key': crypto.createHmac('sha512', 'QUANSIUM-RKG-1').update(SECRET).digest(),
  'SK.seed': SEEDS.subarray(0, 24),
  'SK.prf': SEEDS.subarray(24, 48),
};

test('the search finds an open session', () => {
  const instance = new Instance();
  instance.restore();
  assert.deepEqual(instance.find({ master: SECRET }), ['master']);
});

test('creating and restoring a session leave no secret', () => {
  const restored = new Instance();
  restored.restore();
  restored.finish({ master: SECRET, phrase: PHRASE });

  const created = new Instance();
  const [handle, phrase, len] = [created.out(4), created.out(256), created.out(4)];
  assert.equal(created.x.session_create(handle, phrase, len), 0);
  created.finish({ master: created.random[0] });
});

test('writing and opening a vault leave no secret', () => {
  const password = utf8('correct horse battery staple');
  const writer = new Instance();
  const handle = writer.restore();
  const out = writer.out(104);
  assert.equal(writer.x.session_write_vault(handle, writer.input(password), password.length, out), 0);
  const vault = writer.read(out, 104);
  const secrets = { master: SECRET, password };
  // Node.js has Argon2 since version 24.7.
  if (crypto.argon2Sync) {
    const header = new DataView(vault.buffer);
    secrets['vault key'] = crypto.argon2Sync('argon2id', {
      message: password,
      nonce: vault.subarray(27, 43),
      memory: header.getUint32(15),
      passes: header.getUint32(19),
      parallelism: header.getUint32(23),
      tagLength: 32,
    });
  }
  writer.finish(secrets);

  for (const [given, status] of [
    [password, 0],
    [utf8('another horse battery staple'), 2012],
  ]) {
    const reader = new Instance();
    const opened = reader.x.session_open_vault(
      reader.input(vault),
      104,
      reader.input(given),
      given.length,
      reader.out(4),
    );
    assert.equal(opened, status);
    reader.finish({ ...secrets, given });
  }
});

test('deriving an account key leaves no secret', () => {
  const instance = new Instance();
  const handle = instance.restore();
  const [mldsa, p256, commitment] = [instance.out(1_952), instance.out(65), instance.out(32)];
  assert.equal(instance.x.session_account_public_key(handle, CHAIN, 0, 0, mldsa, p256, commitment), 0);
  // The values searched for are those of the key.
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(bytes32(D));
  assert.deepEqual(Buffer.from(instance.read(p256, 65)), ecdh.getPublicKey());
  const mask = scalar(instance.random.at(-1));
  instance.finish({
    ...KEYS,
    'mask input': instance.random.at(-1),
    mask: bytes32(mask),
    'masked key': bytes32((D - mask + ORDER) % ORDER),
  });
});

test('signing leaves no secret', () => {
  const hash = crypto.randomBytes(32);
  const instance = new Instance();
  const handle = instance.restore();
  const [field, len] = [instance.out(41_559), instance.out(4)];
  const account = instance.input(ACCOUNT);
  assert.equal(
    instance.x.session_sign_message(handle, CHAIN, 0, 0, account, instance.input(hash), field, len),
    0,
  );
  const signature = instance.read(field, instance.number(len));

  // The ECDSA signature in DER follows the version, the expanded key, the public key and the ML-DSA signature.
  const der = signature.subarray(41_495 - 8);
  assert.equal(der[0], 0x30);
  const r = integer(der.subarray(4, 4 + der[3]));
  const s = integer(der.subarray(6 + der[3]));
  const context = Buffer.concat([utf8('QUANSIUM-MSG-1'), u64(CHAIN), ACCOUNT]);
  const message = Buffer.concat([
    utf8('CompositeAlgorithmSignatures2025COMPSIG-MLDSA65-ECDSA-P256-SHA512'),
    Buffer.from([context.length]),
    context,
    crypto.createHash('sha512').update(hash).digest(),
  ]);
  const digest = integer(crypto.createHash('sha256').update(message).digest());
  const nonce = (inverse(s) * (digest + r * D)) % ORDER;
  // The nonce is the right one if it gives r.
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(bytes32(nonce));
  assert.equal(integer(ecdh.getPublicKey().subarray(1, 33)) % ORDER, r);

  const [rnd, extra, input, factorInput] = instance.random.slice(-4);
  const mask = scalar(input);
  const factor = scalar(factorInput);
  instance.finish({
    ...KEYS,
    nonce: bytes32(nonce),
    'inverse of the nonce': bytes32(inverse(nonce)),
    'ML-DSA randomness': rnd,
    'ECDSA randomness': extra,
    'mask input': input,
    mask: bytes32(mask),
    'masked nonce': bytes32((nonce - mask + ORDER) % ORDER),
    'factor input': factorInput,
    factor: bytes32(factor),
    'nonce times factor': bytes32((nonce * factor) % ORDER),
    'key times factor': bytes32((D * factor) % ORDER),
  });
});

test('recovery leaves no secret', () => {
  const phrase = utf8(RECOVERY);
  const created = new Instance();
  const buffers = [created.out(256), created.out(4), created.out(48)];
  assert.equal(created.x.recovery_create(...buffers), 0);
  created.finish({ recovery: created.random[0] });

  const derived = new Instance();
  assert.equal(derived.x.recovery_public_key(derived.input(phrase), phrase.length, derived.out(48)), 0);
  derived.finish(RECOVERY_KEYS);

  const signer = new Instance();
  const signed = signer.x.recovery_sign(
    signer.input(phrase),
    phrase.length,
    CHAIN,
    signer.input(ACCOUNT),
    0n,
    signer.input(crypto.randomBytes(32)),
    signer.out(16_224),
  );
  assert.equal(signed, 0);
  signer.finish(RECOVERY_KEYS);
});

test('a stopped instance is erased and its handles are not used again', async () => {
  const Instance = WebAssembly.Instance;
  const errors = [new WebAssembly.RuntimeError('unreachable'), new RangeError('Maximum call stack size exceeded')];
  const instances = [];
  let stop;
  // Every instance throws `stop` in the middle of signing, if it is set.
  WebAssembly.Instance = function (module, imports) {
    const { exports } = new Instance(module, imports);
    instances.push(exports);
    const session_sign_message = (...args) => {
      if (stop) throw stop;
      return exports.session_sign_message(...args);
    };
    return { exports: { ...exports, session_sign_message } };
  };
  try {
    const core = await Core.create(MODULE);
    const key = { chainId: CHAIN, accountIndex: 0, keyIndex: 0 };
    const sign = (handle) => core.signMessage(handle, key, ACCOUNT, new Uint8Array(32));
    const unknown = (error) => error instanceof CoreError && error.code === 2015;
    const handles = [core.restoreSession(BACKUP)];
    for (const error of errors) {
      const memory = instances.at(-1).memory;
      assert.ok(Buffer.from(memory.buffer).includes(SECRET));
      stop = error;
      assert.throws(() => sign(handles.at(-1)), error);
      stop = undefined;
      assert.ok(new Uint8Array(memory.buffer).every((byte) => byte === 0));

      const next = core.restoreSession(BACKUP);
      for (const handle of handles) {
        assert.throws(() => sign(handle), unknown);
        assert.throws(() => core.closeSession(handle), unknown);
      }
      assert.ok(next > handles.at(-1));
      assert.equal(core.accountPublicKey(next, key).commitment.length, 32);
      handles.push(next);
    }
    // An error of an argument does not end the sessions.
    assert.throws(() => core.signMessage(handles.at(-1), undefined, ACCOUNT, new Uint8Array(32)), TypeError);
    sign(handles.at(-1));
    assert.equal(instances.length, 1 + errors.length);
  } finally {
    WebAssembly.Instance = Instance;
  }
});
