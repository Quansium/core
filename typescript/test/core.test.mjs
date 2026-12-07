// Tests of the wrapper in Node.js, run with `npm test` after `npm run build`.

import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { describe, it, mock } from 'node:test';

import { Core, CoreError, ELYSIUM_MAINNET, ELYSIUM_TESTNET, ENTRY_POINT_V0_9 } from '../dist/index.js';

// The phrases of the tests of quansium-core.
const BACKUP =
  'cactus absurd avoid scissors anxiety gather lottery category door army half long cage bachelor another expect people blade school educate curtain scrub monitor lamp hire';
const RECOVERY =
  'cactus absurd avoid scissors anxiety gather lottery category door army half long cage bachelor another expect people blade school educate curtain scrub monitor latin pigeon';

const KEY = { chainId: ELYSIUM_TESTNET, accountIndex: 0, keyIndex: 0 };
const ACCOUNT = new Uint8Array(20).fill(0x11);
const HASH = new Uint8Array(32).fill(7);

const hex = (bytes) => Buffer.from(bytes).toString('hex');
const bytes = (text) => new Uint8Array(Buffer.from(text.replace(/^0x/, ''), 'hex'));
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

const core = await Core.create();

/** Asserts that `body` throws a CoreError with `code`. */
function throwsCode(body, code) {
  assert.throws(body, (error) => error instanceof CoreError && error.code === code);
}

describe('Core', () => {
  it('derives the values that quansium-core derives natively', () => {
    // The same values are checked natively by the tests of quansium-wasm.
    const handle = core.restoreSession(BACKUP);
    const key = core.accountPublicKey(handle, KEY);
    assert.equal(hex(key.commitment), '7ae82e612f1a033bc5e3e3642f74d711f7f92353d48172cfdb9769be5f83d1f0');
    assert.equal(
      hex(key.p256PublicKey),
      '04cea7c8bc2ade6d2ef173b0244695f2f59e863ef9620d8b9e7e51dd5280a209d5' +
        '5401fabe5a56c3d206df1747ec3aeec40ae8e2633c77fffdac825ab152b19bab',
    );
    assert.equal(key.mldsaPublicKey.length, 1952);
    assert.deepEqual(core.keyCommitment(key.mldsaPublicKey, key.p256PublicKey), key.commitment);
    const recoveryKey = core.recoveryPublicKey(RECOVERY);
    assert.equal(
      hex(recoveryKey),
      '0bd890a199ff7d6460c0e386fa01c5880f151eca5d00657ef730c976362f2096c13b25e97bf6d199261a68492fb4c97f',
    );
    assert.equal(
      hex(core.accountSalt(key.commitment, recoveryKey)),
      '8fc6926f05368d1592f1c1f3171a239497b86f3166abafcdf133b5e1eb9f3ddb',
    );
    core.closeSession(handle);
  });

  it('opens sessions from a new secret, a phrase and a vault', () => {
    const { handle, backupPhrase } = core.createSession();
    assert.equal(backupPhrase.split(' ').length, 25);
    const restored = core.restoreSession(backupPhrase);
    assert.ok(restored > handle);
    const vault = core.writeVault(handle, 'correct horse');
    assert.equal(vault.length, 104);
    const opened = core.openVault(vault, 'correct horse');
    const commitment = core.accountPublicKey(handle, KEY).commitment;
    assert.deepEqual(core.accountPublicKey(restored, KEY).commitment, commitment);
    assert.deepEqual(core.accountPublicKey(opened, KEY).commitment, commitment);
    throwsCode(() => core.openVault(vault, 'correct horse '), 2012);
    throwsCode(() => core.restoreSession(RECOVERY), 2009);
    for (const h of [handle, restored, opened]) core.closeSession(h);
    throwsCode(() => core.closeSession(handle), 2015);
    throwsCode(() => core.accountPublicKey(handle, KEY), 2015);
  });

  it('normalizes the password to Normalization Form C', () => {
    const { handle } = core.createSession();
    const vault = core.writeVault(handle, 'päss');
    const opened = core.openVault(vault, 'päss');
    core.closeSession(opened);
    core.closeSession(handle);
  });

  it('closes all sessions', () => {
    const first = core.createSession().handle;
    const second = core.createSession().handle;
    core.closeAllSessions();
    throwsCode(() => core.closeSession(first), 2015);
    throwsCode(() => core.closeSession(second), 2015);
  });

  it('signs and verifies messages', () => {
    const { handle } = core.createSession();
    const { mldsaPublicKey, commitment } = core.accountPublicKey(handle, KEY);
    const field = core.signMessage(handle, KEY, ACCOUNT, HASH);
    assert.ok(field.length >= 41_495 && field.length <= 41_559);
    assert.equal(field[0], 1);
    assert.deepEqual(core.fieldCommitment(field), commitment);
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
    assert.throws(() => core.verifyMessage(changed, commitment, mldsaPublicKey, ELYSIUM_TESTNET, ACCOUNT, HASH), CoreError);
    assert.notDeepEqual(core.signMessage(handle, KEY, ACCOUNT, HASH), field);
    core.closeSession(handle);
  });

  it('signs and verifies user operations for their purpose only', () => {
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
  });

  it('signs and verifies recovery requests', () => {
    const { recoveryPhrase, recoveryKey } = core.createRecoveryPhrase();
    assert.equal(recoveryPhrase.split(' ').length, 25);
    assert.deepEqual(core.recoveryPublicKey(recoveryPhrase), recoveryKey);
    const newKey = new Uint8Array(32).fill(9);
    const signature = core.signRecoveryRequest(recoveryPhrase, ELYSIUM_TESTNET, ACCOUNT, 3n, newKey);
    assert.equal(signature.length, 16_224);
    core.verifyRecoveryRequest(recoveryKey, ELYSIUM_TESTNET, ACCOUNT, 3n, newKey, signature);
    throwsCode(() => core.verifyRecoveryRequest(recoveryKey, ELYSIUM_TESTNET, ACCOUNT, 4n, newKey, signature), 1009);
    throwsCode(() => core.signRecoveryRequest(BACKUP, ELYSIUM_TESTNET, ACCOUNT, 3n, newKey), 2010);
    assert.equal(core.recoveryKeyId(recoveryKey).length, 32);
  });

  it('computes addresses with CREATE2', () => {
    // Example 1 of EIP-1014.
    const address = core.create2Address(new Uint8Array(20), new Uint8Array(32), bytes(
      'bc36789e7a1e281436464229828f817d6612f7b477d66591ff96a9e064bcc98a',
    ));
    assert.equal(hex(address), '4d1a2e2bb4f88f0250f26ffff098b0b30b26bf38');
    assert.notDeepEqual(core.accountSalt(new Uint8Array(32)), core.accountSalt(new Uint8Array(32), new Uint8Array(48)));
  });

  it('rejects arguments of the wrong length or range', () => {
    throwsCode(() => core.signMessage(1, KEY, new Uint8Array(19), HASH), 1001);
    throwsCode(() => core.keyCommitment(new Uint8Array(1952), new Uint8Array(64)), 1001);
    throwsCode(() => core.keyCommitment(new Uint8Array(1952), new Uint8Array(65)), 1004);
    throwsCode(() => core.closeSession(-1), 3001);
    throwsCode(() => core.closeSession(2 ** 32), 3001);
    throwsCode(() => core.closeSession(1.5), 3001);
    throwsCode(() => core.accountPublicKey(1, { ...KEY, chainId: -1n }), 3001);
    throwsCode(() => core.accountPublicKey(1, { ...KEY, chainId: 2n ** 64n }), 3001);
    throwsCode(() => core.signOperation(1, KEY, 'message', ENTRY_POINT, OPERATION), 3001);
    throwsCode(() => core.signOperation(1, KEY, 'operation', ENTRY_POINT, { ...OPERATION, nonce: new Uint8Array(31) }), 1001);
    throwsCode(() => core.fieldCommitment(new Uint8Array()), 1001);
    throwsCode(() => core.restoreSession('one two'), 2004);
  });

  it('ends an operation when the random source fails', () => {
    const failing = mock.method(globalThis.crypto, 'getRandomValues', () => {
      throw new Error('no randomness');
    });
    try {
      throwsCode(() => core.createSession(), 2002);
      throwsCode(() => core.createRecoveryPhrase(), 2002);
    } finally {
      failing.mock.restore();
    }
    core.closeSession(core.createSession().handle);
  });

  it('names its errors', () => {
    const error = new CoreError(2015);
    assert.equal(error.name, 'CoreError');
    assert.equal(error.message, 'the session is not open');
    assert.equal(new CoreError(9999).message, 'unknown error 9999');
  });

  it('loads the module from bytes, a compiled module and a URL', async () => {
    const url = new URL('../dist/core.wasm', import.meta.url);
    const wasm = await readFile(url);
    const module = await WebAssembly.compile(wasm);
    for (const source of [wasm, module, url]) {
      const other = await Core.create(source);
      // Each instance has its own table of sessions.
      assert.equal(other.createSession().handle, 1);
    }
    await assert.rejects(Core.create(new Response('missing', { status: 404 })), /HTTP 404/);
    await assert.doesNotReject(Core.create(new Response(wasm)));
  });

  it('names the chains', () => {
    assert.equal(ELYSIUM_MAINNET, 99_901n);
    assert.equal(ELYSIUM_TESTNET, 99_801n);
    assert.equal(ENTRY_POINT.length, 20);
  });
});
