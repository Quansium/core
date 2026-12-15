// Tests of the wrapper that run unchanged in Node.js and in browsers. Each test receives an environment
// with the instance of Core and the ways to load the module in that runtime.

import { Core, CoreError, ELYSIUM_MAINNET, ELYSIUM_TESTNET, ENTRY_POINT_V0_9 } from '../dist/index.js';

// The phrases of the tests of quansium-core.
const BACKUP =
  'cactus absurd avoid scissors anxiety gather lottery category door army half long cage bachelor another expect people blade school educate curtain scrub monitor lamp hire';
const RECOVERY =
  'cactus absurd avoid scissors anxiety gather lottery category door army half long cage bachelor another expect people blade school educate curtain scrub monitor latin pigeon';

const KEY = { chainId: ELYSIUM_TESTNET, accountIndex: 0, keyIndex: 0 };
const ACCOUNT = new Uint8Array(20).fill(0x11);
const HASH = new Uint8Array(32).fill(7);

const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
const bytes = (text) => Uint8Array.from(text.replace(/^0x/, '').match(/../g) ?? [], (pair) => parseInt(pair, 16));
const ENTRY_POINT = bytes(ENTRY_POINT_V0_9);

const OPERATION = {
  sender: ACCOUNT,
  nonce: new Uint8Array(32),
  initCode: new Uint8Array(),
  callData: new Uint8Array([0xb6, 0x1d, 0x27, 0xf6]),
  accountGasLimits: new Uint8Array(32).fill(1),
  preVerificationGas: new Uint8Array(32).fill(2),
  gasFees: new Uint8Array(32).fill(3),
  paymasterAndData: new Uint8Array(),
};

function ok(condition, message = 'assertion failed') {
  if (!condition) throw new Error(message);
}

function equal(actual, expected) {
  if (actual !== expected) throw new Error(`expected ${String(expected)}, got ${String(actual)}`);
}

function same(actual, expected) {
  equal(hex(actual), hex(expected));
}

function throwsCode(body, code) {
  try {
    body();
  } catch (error) {
    if (error instanceof CoreError && error.code === code) return;
    throw new Error(`expected CoreError ${code}, got ${error}`);
  }
  throw new Error(`expected CoreError ${code}, nothing was thrown`);
}

/** Runs `body` while `crypto.getRandomValues` throws. */
function withFailingRandom(body) {
  const crypto = globalThis.crypto;
  const own = Object.getOwnPropertyDescriptor(crypto, 'getRandomValues');
  Object.defineProperty(crypto, 'getRandomValues', {
    configurable: true,
    writable: true,
    value: () => {
      throw new Error('no randomness');
    },
  });
  try {
    body();
  } finally {
    if (own) Object.defineProperty(crypto, 'getRandomValues', own);
    else delete crypto.getRandomValues;
  }
}

// Error codes of the reasons in the vector files of core/vectors.
const REASONS = {
  'invalid-length': 1001,
  'invalid-paymaster-signature-length': 1003,
  'invalid-public-key': 1004,
  'unsupported-version': 1005,
  'invalid-signature-encoding': 1006,
  'commitment-mismatch': 1007,
  'key-mismatch': 1008,
  'invalid-signature': 1009,
  'other-wallet': 2003,
  'word-count': 2004,
  'unknown-word': 2005,
  'mistyped': 2007,
  'both-kinds': 2008,
  'recovery-phrase-not-expected': 2009,
  'backup-phrase-not-expected': 2010,
  'cannot-open': 2012,
};

/** The error code of an invalid case, where unknown-version depends on the format. */
function reasonCode(reason, format) {
  if (reason === 'unknown-version') return format === 'vault' ? 2011 : 2006;
  const code = REASONS[reason];
  if (code === undefined) throw new Error(`unknown reason ${reason}`);
  return code;
}

function rejects(body, reason, format, comment) {
  try {
    throwsCode(body, reasonCode(reason, format));
  } catch (error) {
    throw new Error(`${comment}: ${error.message}`);
  }
}

function operationOf(op) {
  return {
    sender: bytes(op.sender),
    nonce: bytes(op.nonce),
    initCode: bytes(op.initCode),
    callData: bytes(op.callData),
    accountGasLimits: bytes(op.accountGasLimits),
    preVerificationGas: bytes(op.preVerificationGas),
    gasFees: bytes(op.gasFees),
    paymasterAndData: bytes(op.paymasterAndData),
  };
}

function verifySignature(core, c) {
  if (c.purpose === 'message') {
    core.verifyMessage(
      bytes(c.signatureField),
      bytes(c.commitment),
      bytes(c.mldsaPublicKey),
      BigInt(c.chainId),
      bytes(c.account),
      bytes(c.hash),
    );
  } else {
    equal(c.operation.sender, c.account);
    core.verifyOperation(
      bytes(c.signatureField),
      bytes(c.commitment),
      bytes(c.mldsaPublicKey),
      c.purpose,
      BigInt(c.chainId),
      bytes(c.entryPoint),
      operationOf(c.operation),
    );
  }
}

function verifyRecovery(core, c) {
  core.verifyRecoveryRequest(
    bytes(c.recoveryPublicKey),
    BigInt(c.chainId),
    bytes(c.account),
    BigInt(c.counter),
    bytes(c.newCommitment),
    bytes(c.signature),
  );
}

export const tests = [
  ['derives the values that quansium-core derives natively', ({ core }) => {
    // The same values are checked natively by the tests of quansium-wasm.
    const handle = core.restoreSession(BACKUP);
    const key = core.accountPublicKey(handle, KEY);
    equal(hex(key.commitment), '7ae82e612f1a033bc5e3e3642f74d711f7f92353d48172cfdb9769be5f83d1f0');
    equal(
      hex(key.p256PublicKey),
      '04cea7c8bc2ade6d2ef173b0244695f2f59e863ef9620d8b9e7e51dd5280a209d5' +
        '5401fabe5a56c3d206df1747ec3aeec40ae8e2633c77fffdac825ab152b19bab',
    );
    equal(key.mldsaPublicKey.length, 1952);
    same(core.keyCommitment(key.mldsaPublicKey, key.p256PublicKey), key.commitment);
    const recoveryKey = core.recoveryPublicKey(RECOVERY);
    equal(
      hex(recoveryKey),
      '0bd890a199ff7d6460c0e386fa01c5880f151eca5d00657ef730c976362f2096c13b25e97bf6d199261a68492fb4c97f',
    );
    equal(
      hex(core.accountSalt(key.commitment, recoveryKey)),
      '8fc6926f05368d1592f1c1f3171a239497b86f3166abafcdf133b5e1eb9f3ddb',
    );
    core.closeSession(handle);
  }],

  ['opens sessions from a new secret, a phrase and a vault', ({ core }) => {
    const { handle, backupPhrase } = core.createSession();
    equal(backupPhrase.split(' ').length, 25);
    const restored = core.restoreSession(backupPhrase);
    ok(restored > handle);
    const vault = core.writeVault(handle, 'correct horse');
    equal(vault.length, 104);
    const opened = core.openVault(vault, 'correct horse');
    const commitment = core.accountPublicKey(handle, KEY).commitment;
    same(core.accountPublicKey(restored, KEY).commitment, commitment);
    same(core.accountPublicKey(opened, KEY).commitment, commitment);
    throwsCode(() => core.openVault(vault, 'correct horse '), 2012);
    throwsCode(() => core.restoreSession(RECOVERY), 2009);
    for (const h of [handle, restored, opened]) core.closeSession(h);
    throwsCode(() => core.closeSession(handle), 2015);
    throwsCode(() => core.accountPublicKey(handle, KEY), 2015);
  }],

  ['normalizes the password to Normalization Form C', ({ core }) => {
    const { handle } = core.createSession();
    const vault = core.writeVault(handle, 'päss');
    const opened = core.openVault(vault, 'päss');
    core.closeSession(opened);
    core.closeSession(handle);
  }],

  ['closes all sessions', ({ core }) => {
    const first = core.createSession().handle;
    const second = core.createSession().handle;
    core.closeAllSessions();
    throwsCode(() => core.closeSession(first), 2015);
    throwsCode(() => core.closeSession(second), 2015);
  }],

  ['signs and verifies messages', ({ core }) => {
    const { handle } = core.createSession();
    const { mldsaPublicKey, commitment } = core.accountPublicKey(handle, KEY);
    const field = core.signMessage(handle, KEY, ACCOUNT, HASH);
    ok(field.length >= 41_495 && field.length <= 41_559);
    equal(field[0], 1);
    same(core.fieldCommitment(field), commitment);
    core.verifyMessage(field, commitment, mldsaPublicKey, ELYSIUM_TESTNET, ACCOUNT, HASH);
    throwsCode(() => core.verifyMessage(field, commitment, mldsaPublicKey, ELYSIUM_MAINNET, ACCOUNT, HASH), 1009);
    throwsCode(
      () => core.verifyMessage(field, commitment, mldsaPublicKey, ELYSIUM_TESTNET, ACCOUNT, new Uint8Array(32)),
      1009,
    );
    throwsCode(
      () => core.verifyMessage(field, new Uint8Array(32), mldsaPublicKey, ELYSIUM_TESTNET, ACCOUNT, HASH),
      1007,
    );
    const changed = field.slice();
    changed[changed.length - 10] ^= 1;
    let rejected = false;
    try {
      core.verifyMessage(changed, commitment, mldsaPublicKey, ELYSIUM_TESTNET, ACCOUNT, HASH);
    } catch (error) {
      rejected = error instanceof CoreError;
    }
    ok(rejected, 'a changed signature was accepted');
    ok(hex(core.signMessage(handle, KEY, ACCOUNT, HASH)) !== hex(field), 'signing is not hedged');
    core.closeSession(handle);
  }],

  ['signs and verifies user operations for their purpose only', ({ core }) => {
    const { handle } = core.createSession();
    const { mldsaPublicKey, commitment } = core.accountPublicKey(handle, KEY);
    for (const purpose of ['operation', 'configuration']) {
      const field = core.signOperation(handle, KEY, purpose, ENTRY_POINT, OPERATION);
      for (const other of ['operation', 'configuration']) {
        const verify = () =>
          core.verifyOperation(field, commitment, mldsaPublicKey, other, ELYSIUM_TESTNET, ENTRY_POINT, OPERATION);
        if (other === purpose) verify();
        else throwsCode(verify, 1009);
      }
      const other = { ...OPERATION, sender: new Uint8Array(20).fill(0x12) };
      throwsCode(
        () => core.verifyOperation(field, commitment, mldsaPublicKey, purpose, ELYSIUM_TESTNET, ENTRY_POINT, other),
        1009,
      );
    }
    core.closeSession(handle);
  }],

  ['signs and verifies recovery requests', ({ core }) => {
    const { recoveryPhrase, recoveryKey } = core.createRecoveryPhrase();
    equal(recoveryPhrase.split(' ').length, 25);
    same(core.recoveryPublicKey(recoveryPhrase), recoveryKey);
    const newKey = new Uint8Array(32).fill(9);
    const signature = core.signRecoveryRequest(recoveryPhrase, ELYSIUM_TESTNET, ACCOUNT, 3n, newKey);
    equal(signature.length, 16_224);
    core.verifyRecoveryRequest(recoveryKey, ELYSIUM_TESTNET, ACCOUNT, 3n, newKey, signature);
    throwsCode(() => core.verifyRecoveryRequest(recoveryKey, ELYSIUM_TESTNET, ACCOUNT, 4n, newKey, signature), 1009);
    throwsCode(() => core.signRecoveryRequest(BACKUP, ELYSIUM_TESTNET, ACCOUNT, 3n, newKey), 2010);
    equal(core.recoveryKeyId(recoveryKey).length, 32);
  }],

  ['computes addresses with CREATE2', ({ core }) => {
    // Example 1 of EIP-1014.
    const initCodeHash = bytes('bc36789e7a1e281436464229828f817d6612f7b477d66591ff96a9e064bcc98a');
    const address = core.create2Address(new Uint8Array(20), new Uint8Array(32), initCodeHash);
    equal(hex(address), '4d1a2e2bb4f88f0250f26ffff098b0b30b26bf38');
    ok(hex(core.accountSalt(new Uint8Array(32))) !== hex(core.accountSalt(new Uint8Array(32), new Uint8Array(48))));
  }],

  ['rejects arguments of the wrong length or range', ({ core }) => {
    throwsCode(() => core.signMessage(1, KEY, new Uint8Array(19), HASH), 1001);
    throwsCode(() => core.keyCommitment(new Uint8Array(1952), new Uint8Array(64)), 1001);
    throwsCode(() => core.keyCommitment(new Uint8Array(1952), new Uint8Array(65)), 1004);
    throwsCode(() => core.closeSession(-1), 3001);
    throwsCode(() => core.closeSession(2 ** 32), 3001);
    throwsCode(() => core.closeSession(1.5), 3001);
    throwsCode(() => core.accountPublicKey(1, { ...KEY, chainId: -1n }), 3001);
    throwsCode(() => core.accountPublicKey(1, { ...KEY, chainId: 2n ** 64n }), 3001);
    throwsCode(() => core.signOperation(1, KEY, 'message', ENTRY_POINT, OPERATION), 3001);
    throwsCode(
      () => core.signOperation(1, KEY, 'operation', ENTRY_POINT, { ...OPERATION, nonce: new Uint8Array(31) }),
      1001,
    );
    // Values that JavaScript would convert to other bytes.
    for (const callData of ['0xb61d27f6', [0xb6, 0x1d], new Uint16Array([0xb61d]), new ArrayBuffer(4), undefined]) {
      throwsCode(() => core.signOperation(1, KEY, 'operation', ENTRY_POINT, { ...OPERATION, callData }), 3001);
    }
    throwsCode(() => core.openVault('vault', 'password'), 3001);
    throwsCode(() => core.fieldCommitment(new Uint8Array()), 1001);
    throwsCode(() => core.restoreSession('one two'), 2004);
  }],

  ['ends an operation when the random source fails', ({ core }) => {
    withFailingRandom(() => {
      throwsCode(() => core.createSession(), 2002);
      throwsCode(() => core.createRecoveryPhrase(), 2002);
    });
    core.closeSession(core.createSession().handle);
  }],

  ['names its errors', () => {
    const error = new CoreError(2015);
    equal(error.name, 'CoreError');
    equal(error.message, 'the session is not open');
    equal(new CoreError(9999).message, 'unknown error 9999');
  }],

  ['loads the module from bytes, a compiled module, a response and a URL', async ({ wasmUrl, wasmBytes }) => {
    const wasm = await wasmBytes();
    const module = await WebAssembly.compile(wasm);
    for (const source of [wasm, module, wasmUrl, new Response(wasm), undefined]) {
      const other = await Core.create(source);
      // Each instance has its own table of sessions.
      equal(other.createSession().handle, 1);
    }
    let message = '';
    try {
      await Core.create(new Response('missing', { status: 404 }));
    } catch (error) {
      message = String(error);
    }
    ok(message.includes('HTTP 404'), `expected HTTP 404, got ${message}`);
  }],

  ['derives the keys of the key derivation vectors', async ({ core, vectors }) => {
    const v = await vectors('key-derivation');
    for (const c of v.accountKeys) {
      const handle = core.restoreSession(c.backupPhrase);
      const key = core.accountPublicKey(handle, {
        chainId: BigInt(c.chainId),
        accountIndex: c.accountIndex,
        keyIndex: c.keyIndex,
      });
      equal(hex(key.mldsaPublicKey), c.mldsaPublicKey);
      equal(hex(key.p256PublicKey), c.p256PublicKey);
      equal(hex(key.commitment), c.commitment);
      core.closeSession(handle);
    }
    for (const c of v.recoveryKeys) equal(hex(core.recoveryPublicKey(c.recoveryPhrase)), c.recoveryPublicKey);
  }],

  ['parses the phrases of the vectors', async ({ core, vectors }) => {
    const v = await vectors('phrases');
    const parse = (phrase, kind) =>
      kind === 'backup' ? core.closeSession(core.restoreSession(phrase)) : core.recoveryPublicKey(phrase);
    for (const c of v.valid) parse(c.phrase, c.kind);
    for (const c of v.invalid) rejects(() => parse(c.phrase, c.expected), c.reason, 'phrases', c.comment);
  }],

  ['opens the vaults of the vectors', async ({ core, vectors }) => {
    const v = await vectors('vault');
    const password = (c) => new TextDecoder('utf-8', { fatal: true }).decode(bytes(c.password));
    for (const c of v.valid) core.closeSession(core.openVault(bytes(c.vault), password(c)));
    for (const c of v.invalid) {
      rejects(() => core.openVault(bytes(c.vault), password(c)), c.reason, 'vault', c.comment);
    }
  }],

  ['computes the values of the account key vectors', async ({ core, vectors }) => {
    const v = await vectors('account-keys');
    for (const c of v.accountKeys) {
      equal(hex(core.keyCommitment(bytes(c.mldsaPublicKey), bytes(c.p256PublicKey))), c.commitment);
    }
    for (const c of v.recoveryKeys) equal(hex(core.recoveryKeyId(bytes(c.recoveryPublicKey))), c.id);
    for (const c of v.salts) {
      const recovery = c.recoveryPublicKey === null ? undefined : bytes(c.recoveryPublicKey);
      equal(hex(core.accountSalt(bytes(c.commitment), recovery)), c.salt);
    }
    for (const c of v.addresses) {
      equal(hex(core.create2Address(bytes(c.factory), bytes(c.salt), bytes(c.initCodeHash))), c.address);
    }
    const mldsa = bytes(v.accountKeys[0].mldsaPublicKey);
    for (const c of v.invalidP256PublicKeys) {
      rejects(() => core.keyCommitment(mldsa, bytes(c.p256PublicKey)), c.reason, 'account-keys', c.comment);
    }
    const p256 = bytes(v.accountKeys[0].p256PublicKey);
    for (const c of v.invalidLengths) {
      const body =
        c.mldsaPublicKey !== undefined
          ? () => core.keyCommitment(bytes(c.mldsaPublicKey), p256)
          : () => core.recoveryKeyId(bytes(c.recoveryPublicKey));
      rejects(body, c.reason, 'account-keys', c.comment);
    }
  }],

  ['verifies the account signature vectors', async ({ core, vectors }) => {
    const v = await vectors('account-signatures');
    for (const c of v.signatures) {
      verifySignature(core, c);
      equal(hex(core.fieldCommitment(bytes(c.signatureField))), c.commitment);
    }
    for (const c of v.invalidSignatures) {
      rejects(() => verifySignature(core, c), c.reason, 'account-signatures', c.comment);
    }
    const { handle } = core.createSession();
    for (const c of v.invalidOperations) {
      const sign = () => core.signOperation(handle, KEY, 'operation', bytes(c.entryPoint), operationOf(c.operation));
      rejects(sign, c.reason, 'account-signatures', c.comment);
    }
    core.closeSession(handle);
  }],

  ['verifies the recovery request vectors', async ({ core, vectors }) => {
    const v = await vectors('recovery-request');
    for (const c of v.signatures) verifyRecovery(core, c);
    for (const c of v.invalidSignatures) {
      rejects(() => verifyRecovery(core, c), c.reason, 'recovery-request', c.comment);
    }
  }],

  ['names the chains', () => {
    equal(ELYSIUM_MAINNET, 99_901n);
    equal(ELYSIUM_TESTNET, 99_801n);
    equal(ENTRY_POINT.length, 20);
  }],
];

/** Creates the instance of Core that the tests share. */
export function shared() {
  return Core.create();
}
