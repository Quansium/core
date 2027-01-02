// Tests of the content of operations and of prepared operations, part of the tests of suite.mjs.

import { checkPreparation, ELYSIUM_MAINNET, ELYSIUM_TESTNET, ENTRY_POINT_V0_9, preparationBody } from '../dist/index.js';
import { bytes, equal, hex, ok, same, throwsCode } from './helpers.mjs';

const A = new Uint8Array(20).fill(0x11);
const B = new Uint8Array(20).fill(0x22);
const FACTORY = new Uint8Array(20).fill(0x33);
const KEY = new Uint8Array(32).fill(0xab);
const RECOVERY_KEY = new Uint8Array(48).fill(0xcd);

const word = (value) => BigInt(value).toString(16).padStart(64, '0');
const pad = (data) => data.padEnd(Math.ceil(data.length / 64) * 64, '0');
const tuple = ({ target, value, data }) =>
  `${hex(target).padStart(64, '0')}${word(value)}${word(96)}${word(data.length)}${pad(hex(data))}`;
const execute = (call) => `0xb61d27f6${tuple(call)}`;
const executeBatch = (calls) => {
  const tuples = calls.map(tuple);
  let at = 32 * calls.length;
  const offsets = tuples.map((encoded) => {
    const offset = word(at);
    at += encoded.length / 2;
    return offset;
  });
  return `0x34fcd5be${word(32)}${word(calls.length)}${offsets.join('')}${tuples.join('')}`;
};
const bytesArgument = (data) => `${word(data.length)}${pad(hex(data))}`;
const pair = (high, low) => `0x${BigInt(high).toString(16).padStart(32, '0')}${BigInt(low).toString(16).padStart(32, '0')}`;

const CALLS = [
  { target: A, value: 10n ** 18n, data: new Uint8Array() },
  { target: B, value: 0n, data: bytes('a9059cbb01') },
];
const CREATION = { factory: FACTORY, commitment: KEY, recoveryKey: RECOVERY_KEY };
const INIT_CODE = `0x${hex(FACTORY)}f8a59370${hex(KEY)}${word(64)}${bytesArgument(RECOVERY_KEY)}`;
const INIT_CODE_WITHOUT = `0x${hex(FACTORY)}f8a59370${hex(KEY)}${word(64)}${word(0)}`;

const REQUEST = { chainId: ELYSIUM_TESTNET, account: A, calls: CALLS, maxCost: 1_230n * 7n };

/** A response of the Developer API to `REQUEST`, with changed fields of the operation. */
function response(fields = {}, others = {}) {
  return {
    chainId: '99801',
    account: `0x${hex(A)}`,
    state: 'prepared',
    entryPoint: ENTRY_POINT_V0_9.toLowerCase(),
    operation: {
      nonce: `0x${word(5)}`,
      initCode: '0x',
      callData: executeBatch(CALLS),
      accountGasLimits: pair(1_000, 200),
      preVerificationGas: pair(0, 30),
      gasFees: pair(0, 7),
      paymasterAndData: '0x',
      ...fields,
    },
    ...others,
  };
}

function operation(callData, fields = {}) {
  const { operation: all } = response({ callData, ...fields });
  return { sender: A, ...Object.fromEntries(Object.entries(all).map(([name, value]) => [name, bytes(value)])) };
}

export const contentTests = [
  [
    'reads the calls of an operation',
    ({ core }) => {
      const { action, purpose, creation, gas, paymaster, maxCost } = core.operationContent(operation(executeBatch(CALLS)));
      equal(action.type, 'calls');
      equal(purpose, 'operation');
      equal(action.calls.length, 2);
      action.calls.forEach((call, index) => {
        same(call.target, CALLS[index].target);
        equal(call.value, CALLS[index].value);
        same(call.data, CALLS[index].data);
      });
      equal(creation, undefined);
      equal(paymaster, undefined);
      equal(Object.values(gas).join(), '1000,200,30,7,0');
      equal(maxCost, 1_230n * 7n);

      const [single] = core.operationContent(operation(execute({ ...CALLS[1], value: 2n ** 256n - 1n }))).action.calls;
      equal(single.value, 2n ** 256n - 1n);
      same(single.data, CALLS[1].data);
      equal(core.operationContent(operation(executeBatch([]))).action.calls.length, 0);
    },
  ],
  [
    'reads changes of the configuration',
    ({ core }) => {
      const read = (callData) => {
        const content = core.operationContent(operation(callData));
        equal(content.purpose, 'configuration');
        return content.action;
      };
      const rotation = read(`0x3d8b711a${hex(KEY)}`);
      equal(rotation.type, 'rotateAccountKey');
      same(rotation.commitment, KEY);
      const recovery = read(`0xd9a8d48d${word(32)}${bytesArgument(RECOVERY_KEY)}`);
      equal(recovery.type, 'setRecoveryKey');
      same(recovery.recoveryKey, RECOVERY_KEY);
      const removal = read(`0xd9a8d48d${word(32)}${word(0)}`);
      equal(removal.type, 'setRecoveryKey');
      equal(removal.recoveryKey, undefined);
      const upgrade = read(`0x6b9f97ef${hex(B).padStart(64, '0')}`);
      equal(upgrade.type, 'requestUpgrade');
      same(upgrade.implementation, B);
      const delay = read(`0x596a8d3e${word(86_400)}`);
      equal(delay.type, 'requestDelayChange');
      equal(delay.delay, 86_400n);
      equal(read('0x0ba234d6').type, 'cancelRecovery');
      equal(read('0x55f29166').type, 'cancelUpgrade');
      equal(read('0x934942a4').type, 'cancelDelayChange');
    },
  ],
  [
    'reads the creation of an account and a paymaster',
    ({ core }) => {
      const paymasterAndData = `0x${hex(B)}${pair(5_000, 600).slice(2)}07`;
      const content = core.operationContent(operation(execute(CALLS[0]), { initCode: INIT_CODE, paymasterAndData }));
      same(content.creation.factory, FACTORY);
      same(content.creation.commitment, KEY);
      same(content.creation.recoveryKey, RECOVERY_KEY);
      same(content.paymaster.address, B);
      equal(content.paymaster.verificationGas, 5_000n);
      equal(content.paymaster.postOpGas, 600n);
      equal(content.maxCost, 6_830n * 7n);
      const without = core.operationContent(operation(execute(CALLS[0]), { initCode: INIT_CODE_WITHOUT }));
      equal(without.creation.recoveryKey, undefined);
    },
  ],
  [
    'refuses operations that it cannot read',
    ({ core }) => {
      for (const callData of ['0x', '0xb61d27f6', '0x00000000', `${execute(CALLS[0])}00`]) {
        throwsCode(() => core.operationContent(operation(callData)), 1010);
      }
      throwsCode(() => core.operationContent({ ...operation(execute(CALLS[0])), nonce: new Uint8Array(31) }), 1001);
      throwsCode(() => core.operationContent({ ...operation(execute(CALLS[0])), callData: 'ab' }), 3001);
    },
  ],
  [
    'asks the API for an operation',
    () => {
      const body = JSON.parse(preparationBody({ ...REQUEST, creation: CREATION }));
      equal(
        JSON.stringify(body),
        JSON.stringify({
          chainId: '99801',
          account: `0x${hex(A)}`,
          calls: [
            { to: `0x${hex(A)}`, value: '1000000000000000000', data: '0x' },
            { to: `0x${hex(B)}`, value: '0', data: '0xa9059cbb01' },
          ],
          creation: { factory: `0x${hex(FACTORY)}`, commitment: `0x${hex(KEY)}`, recoveryKey: `0x${hex(RECOVERY_KEY)}` },
        }),
      );
      ok(!('creation' in JSON.parse(preparationBody(REQUEST))));
      const without = { ...CREATION, recoveryKey: undefined };
      ok(!('recoveryKey' in JSON.parse(preparationBody({ ...REQUEST, creation: without })).creation));
    },
  ],
  [
    'accepts a prepared operation that does what was asked',
    ({ core }) => {
      const checked = checkPreparation(core, REQUEST, response());
      same(checked.operation.sender, A);
      equal(checked.operation.nonce[31], 5);
      same(checked.operation.callData, bytes(executeBatch(CALLS)));
      same(checked.entryPoint, bytes(ENTRY_POINT_V0_9));
      equal(checked.content.purpose, 'operation');
      const single = { ...REQUEST, calls: [CALLS[1]] };
      checkPreparation(core, single, response({ callData: execute(CALLS[1]) }));
      const created = { ...REQUEST, creation: CREATION };
      checkPreparation(core, created, response({ initCode: INIT_CODE }));
      // The account can exist already, and the creation is not needed then.
      checkPreparation(core, created, response());
    },
  ],
  [
    'refuses a prepared operation that differs from the request',
    ({ core }) => {
      const created = { ...REQUEST, creation: CREATION };
      const withCalls = (calls) => response({ callData: executeBatch(calls) });
      for (const [request, answer] of [
        [REQUEST, withCalls([{ ...CALLS[0], target: B }, CALLS[1]])],
        [REQUEST, withCalls([{ ...CALLS[0], value: CALLS[0].value + 1n }, CALLS[1]])],
        [REQUEST, withCalls([CALLS[0], { ...CALLS[1], data: bytes('a9059cbb02') }])],
        [REQUEST, withCalls([CALLS[0], { ...CALLS[1], data: bytes('a9059cbb0100') }])],
        [REQUEST, withCalls([CALLS[0], { ...CALLS[1], data: bytes('a9059cbb') }])],
        [REQUEST, withCalls([CALLS[1], CALLS[0]])],
        [REQUEST, withCalls([CALLS[0]])],
        [REQUEST, withCalls([...CALLS, CALLS[1]])],
        [REQUEST, response({ callData: `0x3d8b711a${hex(KEY)}` })],
        [REQUEST, response({ nonce: `0x${'00'.repeat(23)}01${'00'.repeat(8)}` })],
        [REQUEST, response({ paymasterAndData: `0x${hex(B)}${pair(0, 0).slice(2)}` })],
        [REQUEST, response({}, { chainId: '99901' })],
        [REQUEST, response({}, { chainId: 99801 })],
        [{ ...REQUEST, chainId: ELYSIUM_MAINNET }, response()],
        [REQUEST, response({}, { account: `0x${hex(B)}` })],
        [REQUEST, response({}, { entryPoint: `0x${hex(B)}` })],
        [REQUEST, response({ initCode: INIT_CODE })],
        [created, response({ initCode: INIT_CODE_WITHOUT })],
        [{ ...created, creation: { ...CREATION, factory: B } }, response({ initCode: INIT_CODE })],
        [{ ...created, creation: { ...CREATION, commitment: new Uint8Array(32) } }, response({ initCode: INIT_CODE })],
        [{ ...created, creation: { ...CREATION, recoveryKey: undefined } }, response({ initCode: INIT_CODE })],
        [{ ...created, creation: { ...CREATION, recoveryKey: new Uint8Array(48) } }, response({ initCode: INIT_CODE })],
      ]) {
        throwsCode(() => checkPreparation(core, request, answer), 3002);
      }
      throwsCode(() => checkPreparation(core, { ...REQUEST, maxCost: REQUEST.maxCost - 1n }, response()), 3004);
      throwsCode(() => checkPreparation(core, REQUEST, response({ gasFees: pair(0, 8) })), 3004);
      throwsCode(() => checkPreparation(core, REQUEST, response({ callData: '0x12345678' })), 1010);
    },
  ],
  [
    'refuses other responses and requests',
    ({ core }) => {
      const { operation: all, ...rest } = response();
      for (const answer of [
        undefined,
        null,
        'prepared',
        {},
        rest,
        { ...rest, operation: null },
        { ...rest, operation: {} },
        response({}, { state: 'reverted' }),
        response({}, { entryPoint: undefined }),
        response({}, { account: 5 }),
        response({ callData: '0xabc' }),
        response({ callData: 'ab' }),
        response({ callData: '0xzz' }),
        response({ callData: `${all.callData}\n` }),
        response({ nonce: [] }),
      ]) {
        throwsCode(() => checkPreparation(core, REQUEST, answer), 3003);
      }
      throwsCode(() => checkPreparation(core, REQUEST, response({ nonce: '0x00' })), 1001);
      for (const change of [
        { chainId: 99801 },
        { maxCost: undefined },
        { maxCost: 5 },
        { account: new Uint8Array(19) },
        { account: 'ab' },
        { calls: [] },
        { calls: undefined },
        { calls: [{ ...CALLS[0], target: new Uint8Array(21) }] },
        { calls: [{ ...CALLS[0], value: 1 }] },
        { calls: [{ ...CALLS[0], value: -1n }] },
        { calls: [{ ...CALLS[0], data: '0x' }] },
        { creation: { ...CREATION, factory: new Uint8Array(19) } },
        { creation: { ...CREATION, commitment: new Uint8Array(33) } },
        { creation: { ...CREATION, recoveryKey: new Uint8Array(47) } },
      ]) {
        throwsCode(() => preparationBody({ ...REQUEST, ...change }), 3001);
        throwsCode(() => checkPreparation(core, { ...REQUEST, ...change }, response()), 3001);
      }
    },
  ],
];
