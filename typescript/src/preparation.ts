import type { AccountCall, AccountCreation, Core, OperationContent, UserOperation } from './index.js';
import { ENTRY_POINT_V0_9 } from './chains.js';
import { CoreError } from './errors.js';

const INVALID_ARGUMENT = 3001;
const DIFFERENT_OPERATION = 3002;
const UNREADABLE_RESPONSE = 3003;
const TOO_EXPENSIVE = 3004;

/** What an application asks the Developer API to prepare. */
export interface PreparationRequest {
  /** Chain ID, for example {@link ELYSIUM_TESTNET}. */
  readonly chainId: bigint;
  /** Address of the account, 20 bytes. */
  readonly account: Uint8Array;
  /** Calls in their order, 1 to 16. */
  readonly calls: readonly AccountCall[];
  /** Needed for an account that does not exist yet. */
  readonly creation?: AccountCreation | undefined;
  /**
   * Most that the gas may cost in the smallest unit of HYPE. It is not sent to the API, which could
   * otherwise ask for more than the owner wants to pay.
   */
  readonly maxCost: bigint;
}

/** A prepared operation that does what the request asks for. */
export interface CheckedPreparation {
  /** Address of the EntryPoint for the signature, 20 bytes. */
  readonly entryPoint: Uint8Array;
  /** Operation to sign, for the purpose of its content. */
  readonly operation: UserOperation;
  /** What the operation does, to be shown to the owner. */
  readonly content: OperationContent;
}

/**
 * The JSON body for `POST /v1/operations/preparations` of the Developer API.
 *
 * @throws {@link CoreError} with the code 3001 if a value of the request has another type or length.
 */
export function preparationBody(request: PreparationRequest): string {
  checkRequest(request);
  const { creation } = request;
  return JSON.stringify({
    chainId: request.chainId.toString(),
    account: toHex(request.account),
    calls: request.calls.map(({ target, value, data }) => ({
      to: toHex(target),
      value: value.toString(),
      data: toHex(data),
    })),
    ...(creation && {
      creation: {
        factory: toHex(creation.factory),
        commitment: toHex(creation.commitment),
        ...(creation.recoveryKey && { recoveryKey: toHex(creation.recoveryKey) }),
      },
    }),
  });
}

/**
 * Checks that the operation in a response of the Developer API does exactly what the request asks for.
 *
 * The chain, the account, the calls, the EntryPoint and the initial keys of a new account must be those of
 * the request, no paymaster may be set, the nonce must have the key 0, and the gas may not cost more than
 * `maxCost`. Everything that the signature covers is read from the operation itself. The other parts of the
 * response, such as the result of the simulation and the implementation of the account, are statements of
 * the API that only a node can confirm.
 *
 * @param response - The parsed JSON of a response with the status 200.
 * @throws {@link CoreError} with the code 3001 if a value of the request has another type or length, 3002 if
 *   the operation differs from the request, 3003 if the response holds no prepared operation, 3004 if the
 *   gas can cost more than `maxCost`, or 1010 if the content of the operation cannot be read.
 */
export function checkPreparation(core: Core, request: PreparationRequest, response: unknown): CheckedPreparation {
  checkRequest(request);
  const { state, chainId, account, entryPoint: entry, operation: fields } = record(response);
  if (state !== 'prepared') throw new CoreError(UNREADABLE_RESPONSE);
  const { nonce, initCode, callData, accountGasLimits, preVerificationGas, gasFees, paymasterAndData } = record(fields);
  const entryPoint = fromHex(entry);
  const operation: UserOperation = {
    // The address of the request and not that of the response goes into the signature.
    sender: request.account.slice(),
    nonce: fromHex(nonce),
    initCode: fromHex(initCode),
    callData: fromHex(callData),
    accountGasLimits: fromHex(accountGasLimits),
    preVerificationGas: fromHex(preVerificationGas),
    gasFees: fromHex(gasFees),
    paymasterAndData: fromHex(paymasterAndData),
  };
  const content = core.operationContent(operation);
  const { action, creation } = content;
  const matches =
    chainId === request.chainId.toString() &&
    equal(fromHex(account), request.account) &&
    toHex(entryPoint) === ENTRY_POINT_V0_9.toLowerCase() &&
    operation.nonce.subarray(0, 24).every((byte) => byte === 0) &&
    content.paymaster === undefined &&
    action.type === 'calls' &&
    action.calls.length === request.calls.length &&
    action.calls.every((call, index) => sameCall(call, request.calls[index])) &&
    (creation === undefined || sameCreation(creation, request.creation));
  if (!matches) throw new CoreError(DIFFERENT_OPERATION);
  if (content.maxCost > request.maxCost) throw new CoreError(TOO_EXPENSIVE);
  return { entryPoint, operation, content };
}

function checkRequest(request: PreparationRequest): void {
  const { account, calls, chainId, creation, maxCost } = request;
  const valid =
    typeof chainId === 'bigint' &&
    typeof maxCost === 'bigint' &&
    isBytes(account, 20) &&
    Array.isArray(calls) &&
    calls.length > 0 &&
    calls.every(
      ({ target, value, data }: AccountCall) =>
        isBytes(target, 20) && typeof value === 'bigint' && value >= 0n && data instanceof Uint8Array,
    ) &&
    (creation === undefined ||
      (isBytes(creation.factory, 20) &&
        isBytes(creation.commitment, 32) &&
        (creation.recoveryKey === undefined || isBytes(creation.recoveryKey, 48))));
  if (!valid) throw new CoreError(INVALID_ARGUMENT);
}

function isBytes(value: unknown, length: number): boolean {
  return value instanceof Uint8Array && value.length === length;
}

function sameCall(call: AccountCall, expected: AccountCall | undefined): boolean {
  return (
    expected !== undefined &&
    equal(call.target, expected.target) &&
    call.value === expected.value &&
    equal(call.data, expected.data)
  );
}

function sameCreation(creation: AccountCreation, expected: AccountCreation | undefined): boolean {
  return (
    expected !== undefined &&
    equal(creation.factory, expected.factory) &&
    equal(creation.commitment, expected.commitment) &&
    equal(creation.recoveryKey ?? new Uint8Array(), expected.recoveryKey ?? new Uint8Array())
  );
}

function equal(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, index) => byte === b[index]);
}

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== 'object' || value === null) throw new CoreError(UNREADABLE_RESPONSE);
  return value as Record<string, unknown>;
}

function toHex(bytes: Uint8Array): string {
  return `0x${Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')}`;
}

function fromHex(text: unknown): Uint8Array {
  if (typeof text !== 'string' || !/^0x(?:[0-9a-fA-F]{2})*$/.test(text)) throw new CoreError(UNREADABLE_RESPONSE);
  const bytes = new Uint8Array(text.length / 2 - 1);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(text.slice(2 * index + 2, 2 * index + 4), 16);
  }
  return bytes;
}
