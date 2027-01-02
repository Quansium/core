/**
 * Quansium Core in WebAssembly.
 *
 * `Core.create()` compiles and instantiates the module once. Its methods are synchronous and run one at a
 * time. Every error of Core is thrown as a {@link CoreError} with the numeric code of the Rust crates.
 *
 * Secret input, passwords and phrases, is copied into the memory of the instance, and the copies are
 * erased by Core after the call. The byte arrays that the wrapper creates from such input are overwritten
 * as well. Strings in the JavaScript heap cannot be overwritten, as stated in the design of Core.
 *
 * @packageDocumentation
 */

import { CoreError } from './errors.js';

export { CoreError } from './errors.js';
export { ELYSIUM_MAINNET, ELYSIUM_TESTNET, ENTRY_POINT_V0_9 } from './chains.js';
export { checkPreparation, preparationBody } from './preparation.js';
export type { CheckedPreparation, PreparationRequest } from './preparation.js';

/** Lengths of the formats, as in the Rust crates. */
const PHRASE_CAPACITY = 256;
const FIELD_CAPACITY = 41_559;
const MLDSA_PUBLIC_KEY_LEN = 1_952;
const P256_PUBLIC_KEY_LEN = 65;
const RECOVERY_PUBLIC_KEY_LEN = 48;
const RECOVERY_SIGNATURE_LEN = 16_224;
const VAULT_LEN = 104;
const ADDRESS_LEN = 20;
const OPERATION_FIXED_LEN = 148;
const CONTENT_LEN = 300;
const CALL_LEN = 60;

/** Largest number of bytes that `crypto.getRandomValues` fills in one call. */
const RANDOM_PART = 65_536;

const INVALID_LENGTH = 1001;
const INVALID_ARGUMENT = 3001;

/** Identifier of an account key, as defined in the specification of key derivation. */
export interface AccountKeyId {
  /** Chain ID, for example {@link ELYSIUM_TESTNET}. */
  readonly chainId: bigint;
  /** Index of the account, from 0 to 2^32 - 1. */
  readonly accountIndex: number;
  /** Index of the key of the account, from 0 to 2^32 - 1. */
  readonly keyIndex: number;
}

/**
 * A user operation of ERC-4337 without its signature, with the fields of `PackedUserOperation`.
 * Numbers are 32 bytes in big-endian order.
 */
export interface UserOperation {
  /** Account that sends the operation, 20 bytes. */
  readonly sender: Uint8Array;
  /** `nonce`, 32 bytes. */
  readonly nonce: Uint8Array;
  /** `initCode`. */
  readonly initCode: Uint8Array;
  /** `callData`. */
  readonly callData: Uint8Array;
  /** `accountGasLimits`, 32 bytes. */
  readonly accountGasLimits: Uint8Array;
  /** `preVerificationGas`, 32 bytes. */
  readonly preVerificationGas: Uint8Array;
  /** `gasFees`, 32 bytes. */
  readonly gasFees: Uint8Array;
  /** `paymasterAndData`. */
  readonly paymasterAndData: Uint8Array;
}

/** Purpose of the signature of a user operation: an execution function or a configuration function. */
export type OperationPurpose = 'operation' | 'configuration';

/** Call that an account makes. */
export interface AccountCall {
  /** Address that is called, 20 bytes. */
  readonly target: Uint8Array;
  /** Amount of HYPE in its smallest unit. */
  readonly value: bigint;
  /** Data of the call, empty for a transfer. */
  readonly data: Uint8Array;
}

/** Creation of an account by its factory. Accept only a factory that you know. */
export interface AccountCreation {
  /** Address of the factory, 20 bytes. */
  readonly factory: Uint8Array;
  /** Commitment to the first account key, 32 bytes. */
  readonly commitment: Uint8Array;
  /** First recovery key, 48 bytes, if the account gets one. */
  readonly recoveryKey?: Uint8Array | undefined;
}

/**
 * Function of the account that a user operation calls: calls of other contracts, or one change of the
 * configuration. `delay` is the new delay in seconds. Without `recoveryKey`, the key is removed.
 */
export type OperationAction =
  | { readonly type: 'calls'; readonly calls: readonly AccountCall[] }
  | { readonly type: 'rotateAccountKey'; readonly commitment: Uint8Array }
  | { readonly type: 'setRecoveryKey'; readonly recoveryKey: Uint8Array | undefined }
  | { readonly type: 'cancelRecovery' }
  | { readonly type: 'requestUpgrade'; readonly implementation: Uint8Array }
  | { readonly type: 'cancelUpgrade' }
  | { readonly type: 'requestDelayChange'; readonly delay: bigint }
  | { readonly type: 'cancelDelayChange' };

/** What a user operation does, what it can cost and who pays. */
export interface OperationContent {
  /** What the account does. */
  readonly action: OperationAction;
  /** Purpose of the signature, which follows from the action. */
  readonly purpose: OperationPurpose;
  /** The account that the operation creates first, if any. */
  readonly creation: AccountCreation | undefined;
  /** Limits for gas and its price. */
  readonly gas: OperationGas;
  /** Contract that pays for the gas. Without one, the account pays. */
  readonly paymaster: OperationPaymaster | undefined;
  /** Largest cost of the gas in the smallest unit of HYPE. */
  readonly maxCost: bigint;
}

/** Limits for gas and its price in a user operation. */
export interface OperationGas {
  /** `verificationGasLimit`. */
  readonly verification: bigint;
  /** `callGasLimit`. */
  readonly call: bigint;
  /** `preVerificationGas`. */
  readonly preVerification: bigint;
  /** `maxFeePerGas`, in the smallest unit of HYPE. */
  readonly maxFee: bigint;
  /** `maxPriorityFeePerGas`, in the smallest unit of HYPE. */
  readonly maxPriorityFee: bigint;
}

/** Paymaster of a user operation and its limits for gas. */
export interface OperationPaymaster {
  /** Address of the contract that pays, 20 bytes. */
  readonly address: Uint8Array;
  /** `paymasterVerificationGasLimit`. */
  readonly verificationGas: bigint;
  /** `paymasterPostOpGasLimit`. */
  readonly postOpGas: bigint;
}

/** Public keys of an account key. */
export interface AccountPublicKey {
  /** ML-DSA-65 public key, 1,952 bytes. */
  readonly mldsaPublicKey: Uint8Array;
  /** P-256 public key, 65 bytes, uncompressed. */
  readonly p256PublicKey: Uint8Array;
  /** Key commitment, 32 bytes, which the account stores. */
  readonly commitment: Uint8Array;
}

/** A session with a new master secret and its backup phrase, which the wallet shows once. */
export interface NewSession {
  /** Handle of the session. */
  readonly handle: number;
  /** Backup phrase of 25 words. */
  readonly backupPhrase: string;
}

/** A new recovery phrase and its recovery key. Core keeps no recovery secret. */
export interface NewRecoveryPhrase {
  /** Recovery phrase of 25 words. */
  readonly recoveryPhrase: string;
  /** Recovery public key, SLH-DSA-SHA2-192s, 48 bytes. */
  readonly recoveryKey: Uint8Array;
}

/**
 * Where the module comes from: a compiled module, its bytes, a response, or a URL. Without a source,
 * `core.wasm` next to this file is loaded.
 */
export type ModuleSource = WebAssembly.Module | BufferSource | Response | URL;

interface Exports {
  readonly memory: WebAssembly.Memory;
  alloc(len: number): number;
  free(ptr: number, len: number): void;
  session_create(handleOut: number, phraseOut: number, phraseLenOut: number): number;
  session_restore(phrase: number, phraseLen: number, handleOut: number): number;
  session_open_vault(vault: number, vaultLen: number, password: number, passwordLen: number, handleOut: number): number;
  session_write_vault(handle: number, password: number, passwordLen: number, vaultOut: number): number;
  session_close(handle: number): number;
  session_close_all(): number;
  session_account_public_key(
    handle: number,
    chainId: bigint,
    accountIndex: number,
    keyIndex: number,
    mldsaOut: number,
    p256Out: number,
    commitmentOut: number,
  ): number;
  session_sign_operation(
    handle: number,
    chainId: bigint,
    accountIndex: number,
    keyIndex: number,
    purpose: number,
    entryPoint: number,
    fixed: number,
    initCode: number,
    initCodeLen: number,
    callData: number,
    callDataLen: number,
    paymasterAndData: number,
    paymasterAndDataLen: number,
    fieldOut: number,
    fieldLenOut: number,
  ): number;
  session_sign_message(
    handle: number,
    chainId: bigint,
    accountIndex: number,
    keyIndex: number,
    account: number,
    hash: number,
    fieldOut: number,
    fieldLenOut: number,
  ): number;
  recovery_create(phraseOut: number, phraseLenOut: number, keyOut: number): number;
  recovery_public_key(phrase: number, phraseLen: number, keyOut: number): number;
  recovery_sign(
    phrase: number,
    phraseLen: number,
    chainId: bigint,
    account: number,
    counter: bigint,
    newKey: number,
    signatureOut: number,
  ): number;
  key_commitment(mldsa: number, p256: number, out: number): number;
  field_commitment(field: number, fieldLen: number, out: number): number;
  operation_content(
    fixed: number,
    initCode: number,
    initCodeLen: number,
    callData: number,
    callDataLen: number,
    paymasterAndData: number,
    paymasterAndDataLen: number,
    headOut: number,
    callsOut: number,
    countOut: number,
  ): number;
  verify_operation(
    field: number,
    fieldLen: number,
    commitment: number,
    mldsa: number,
    purpose: number,
    chainId: bigint,
    entryPoint: number,
    fixed: number,
    initCode: number,
    initCodeLen: number,
    callData: number,
    callDataLen: number,
    paymasterAndData: number,
    paymasterAndDataLen: number,
  ): number;
  verify_message(
    field: number,
    fieldLen: number,
    commitment: number,
    mldsa: number,
    chainId: bigint,
    account: number,
    hash: number,
  ): number;
  verify_recovery_request(
    recoveryKey: number,
    chainId: bigint,
    account: number,
    counter: bigint,
    newKey: number,
    signature: number,
    signatureLen: number,
  ): number;
  recovery_key_id(key: number, out: number): number;
  account_salt(commitment: number, recoveryKey: number, out: number): number;
  create2_address(deployer: number, salt: number, initCodeHash: number, out: number): number;
}

/** Buffers of one call in the memory of the instance, erased and released when the call ends. */
class Frame {
  readonly #exports: Exports;
  readonly #buffers: Array<readonly [number, number]> = [];
  /** Whether the instance had no memory for a buffer. */
  exhausted = false;

  constructor(exports: Exports) {
    this.#exports = exports;
  }

  /** A zeroed buffer of `len` bytes, or the null pointer for no bytes. */
  alloc(len: number): number {
    if (len === 0) return 0;
    const ptr = this.#exports.alloc(len);
    if (ptr === 0) {
      this.exhausted = true;
      throw new RangeError('Core could not allocate memory');
    }
    this.#buffers.push([ptr, len]);
    return ptr;
  }

  /** A buffer with a copy of `bytes`. Other types are rejected, because their values would be converted. */
  input(bytes: Uint8Array): number {
    if (!(bytes instanceof Uint8Array)) throw new CoreError(INVALID_ARGUMENT);
    const ptr = this.alloc(bytes.length);
    this.view(ptr, bytes.length).set(bytes);
    return ptr;
  }

  /** A buffer with a copy of `bytes`, which is then overwritten with zeros. */
  secret(bytes: Uint8Array): number {
    try {
      return this.input(bytes);
    } finally {
      bytes.fill(0);
    }
  }

  /** A buffer with `bytes`, which must have `len` bytes. */
  fixed(bytes: Uint8Array, len: number): number {
    if (!(bytes instanceof Uint8Array) || bytes.length !== len) throw new CoreError(INVALID_LENGTH);
    return this.input(bytes);
  }

  view(ptr: number, len: number): Uint8Array {
    return new Uint8Array(this.#exports.memory.buffer, ptr, len);
  }

  /** A copy of `len` bytes at `ptr`. */
  read(ptr: number, len: number): Uint8Array {
    return this.view(ptr, len).slice();
  }

  /** A number of 4 bytes in little-endian order at `ptr`. */
  u32(ptr: number): number {
    return new DataView(this.#exports.memory.buffer).getUint32(ptr, true);
  }

  /** Reads text from `len` bytes at `ptr` and overwrites the copy that was decoded. */
  text(ptr: number, len: number): string {
    const bytes = this.read(ptr, len);
    try {
      return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } finally {
      bytes.fill(0);
    }
  }

  release(): void {
    for (const [ptr, len] of this.#buffers) this.#exports.free(ptr, len);
    this.#buffers.length = 0;
  }
}

/**
 * Whether the error ended a call inside the instance: a trap, or an exhausted call stack, which is a
 * `RangeError` or, in Firefox, an `InternalError`.
 */
function stopsInstance(error: unknown): boolean {
  return (
    error instanceof WebAssembly.RuntimeError ||
    error instanceof RangeError ||
    (error instanceof Error && error.name === 'InternalError')
  );
}

/** Throws the error of a status other than 0. */
function check(status: number): void {
  if (status !== 0) throw new CoreError(status);
}

function u32(value: number): number {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff_ffff) throw new CoreError(INVALID_ARGUMENT);
  return value;
}

function u64(value: bigint): bigint {
  if (typeof value !== 'bigint' || value < 0n || value > 0xffff_ffff_ffff_ffffn) {
    throw new CoreError(INVALID_ARGUMENT);
  }
  return value;
}

function purposeCode(purpose: OperationPurpose): number {
  switch (purpose) {
    case 'operation':
      return 0;
    case 'configuration':
      return 1;
    default:
      throw new CoreError(INVALID_ARGUMENT);
  }
}

/** UTF-8 bytes of a phrase or password. */
function utf8(text: string): Uint8Array {
  if (typeof text !== 'string') throw new CoreError(INVALID_ARGUMENT);
  return new TextEncoder().encode(text);
}

/** The buffers of a user operation: the fixed fields in order and the three variable fields. */
function operationBuffers(frame: Frame, operation: UserOperation): [number, number, number, number, number, number, number] {
  const fields = [
    [operation.sender, ADDRESS_LEN],
    [operation.nonce, 32],
    [operation.accountGasLimits, 32],
    [operation.preVerificationGas, 32],
    [operation.gasFees, 32],
  ] as const;
  const fixed = new Uint8Array(OPERATION_FIXED_LEN);
  let at = 0;
  for (const [bytes, len] of fields) {
    if (!(bytes instanceof Uint8Array) || bytes.length !== len) throw new CoreError(INVALID_LENGTH);
    fixed.set(bytes, at);
    at += len;
  }
  return [
    frame.input(fixed),
    frame.input(operation.initCode),
    operation.initCode.length,
    frame.input(operation.callData),
    operation.callData.length,
    frame.input(operation.paymasterAndData),
    operation.paymasterAndData.length,
  ];
}

/** A number in big-endian order. */
function bigEndian(bytes: Uint8Array): bigint {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
}

/** Reads the output of `operation_content`. `calls` holds an entry for each call. */
function readContent(head: Uint8Array, calls: Uint8Array, callData: Uint8Array): OperationContent {
  let at = 0;
  const take = (len: number): Uint8Array => head.slice(at, (at += len));
  const byte = (): number => take(1)[0] ?? 0;
  const number = (): bigint => bigEndian(take(16));
  const code = byte();
  const argumentLen = byte();
  const action = readAction(code, take(RECOVERY_PUBLIC_KEY_LEN).slice(0, argumentLen), calls, callData);
  const created = byte();
  const factory = take(ADDRESS_LEN);
  const commitment = take(32);
  const recoveryKey = take(RECOVERY_PUBLIC_KEY_LEN);
  const sponsored = byte() === 1;
  const address = take(ADDRESS_LEN);
  const gas = {
    verification: number(),
    call: number(),
    preVerification: number(),
    maxFee: number(),
    maxPriorityFee: number(),
  };
  const paymaster = { address, verificationGas: number(), postOpGas: number() };
  return {
    action,
    purpose: action.type === 'calls' ? 'operation' : 'configuration',
    creation: created === 0 ? undefined : { factory, commitment, recoveryKey: created === 2 ? recoveryKey : undefined },
    gas,
    paymaster: sponsored ? paymaster : undefined,
    maxCost: number(),
  };
}

function readAction(code: number, argument: Uint8Array, calls: Uint8Array, callData: Uint8Array): OperationAction {
  switch (code) {
    case 0: {
      const view = new DataView(calls.buffer, calls.byteOffset, calls.length);
      const list: AccountCall[] = [];
      for (let at = 0; at < calls.length; at += CALL_LEN) {
        const offset = view.getUint32(at + 52, true);
        list.push({
          target: calls.slice(at, at + ADDRESS_LEN),
          value: bigEndian(calls.subarray(at + ADDRESS_LEN, at + 52)),
          data: callData.slice(offset, offset + view.getUint32(at + 56, true)),
        });
      }
      return { type: 'calls', calls: list };
    }
    case 1:
      return { type: 'rotateAccountKey', commitment: argument };
    case 2:
      return { type: 'setRecoveryKey', recoveryKey: argument.length === 0 ? undefined : argument };
    case 3:
      return { type: 'cancelRecovery' };
    case 4:
      return { type: 'requestUpgrade', implementation: argument };
    case 5:
      return { type: 'cancelUpgrade' };
    case 6:
      return { type: 'requestDelayChange', delay: bigEndian(argument) };
    case 7:
      return { type: 'cancelDelayChange' };
    default:
      throw new CoreError(INVALID_ARGUMENT);
  }
}

async function compile(source: ModuleSource): Promise<WebAssembly.Module> {
  if (source instanceof WebAssembly.Module) return source;
  if (source instanceof URL) {
    if (source.protocol === 'file:') {
      // Node.js has no fetch for files. The name is kept in a variable so that bundlers for browsers
      // do not include the module.
      const name = 'node:fs/promises';
      const { readFile } = (await import(/* @vite-ignore */ name)) as {
        readFile(path: URL): Promise<Uint8Array<ArrayBuffer>>;
      };
      return WebAssembly.compile(await readFile(source));
    }
    return compile(await fetch(source));
  }
  if (source instanceof Response) {
    if (!source.ok) throw new Error(`Core could not load the module: HTTP ${source.status}`);
    return WebAssembly.compile(await source.arrayBuffer());
  }
  return WebAssembly.compile(source);
}

function instantiate(module: WebAssembly.Module): Exports {
  let memory: WebAssembly.Memory | undefined;
  const imports = {
    quansium: {
      // Called by the custom backend of getrandom. Returns 0 on success, as set in decision 0043.
      random_fill(ptr: number, len: number): number {
        try {
          if (memory === undefined) return 1;
          for (let at = 0; at < len; at += RANDOM_PART) {
            const part = new Uint8Array(memory.buffer, ptr + at, Math.min(RANDOM_PART, len - at));
            globalThis.crypto.getRandomValues(part);
          }
          return 0;
        } catch {
          return 1;
        }
      },
    },
  };
  const exports = new WebAssembly.Instance(module, imports).exports as unknown as Exports;
  memory = exports.memory;
  return exports;
}

/**
 * Quansium Core in one WebAssembly instance.
 *
 * Besides the errors of its description, a method throws a {@link CoreError} with the code 2001 if a
 * backend fails, which marks a defect, with the code 3001 if bytes are not a `Uint8Array`, and a
 * `RangeError` if a buffer cannot be allocated. After a trap, a `WebAssembly.RuntimeError`, and after an
 * exhausted call stack the instance is replaced by a new one and all sessions end. Their handles are not
 * used again.
 */
export class Core {
  readonly #module: WebAssembly.Module;
  /** Undefined after a trap, until the next call. */
  #exports: Exports | undefined;
  /** The last handle that was returned. */
  #last = 0;
  /** The last handle that was returned before the current instance, which counts its sessions from 1. */
  #before = 0;

  private constructor(module: WebAssembly.Module) {
    this.#module = module;
    this.#exports = instantiate(module);
  }

  /**
   * Compiles and instantiates the module. Without a source, `core.wasm` of the package is loaded.
   *
   * A source other than the package must be trusted, because the module handles the secrets of the wallet.
   *
   * @throws `Error` if a response has an HTTP error, or the error of the platform if the module cannot be
   *   loaded or compiled.
   */
  static async create(source?: ModuleSource): Promise<Core> {
    return new Core(await compile(source ?? new URL('./core.wasm', import.meta.url)));
  }

  /** Records the session that the instance opened and returns its handle, which is never returned again. */
  #opened(own: number): number {
    this.#last = this.#before + own;
    return this.#last;
  }

  /** The number of a session in the current instance, or 0, which is never open, for an earlier handle. */
  #own(handle: number): number {
    return Math.max(u32(handle) - this.#before, 0);
  }

  /**
   * Runs one call with its buffers. If the instance is stopped by a trap or by an exhausted call stack, the
   * next call gets a new one, so all sessions end, as set in the design of Core, and the error is thrown
   * again. The memory of the stopped instance is overwritten, because Core could not erase its secrets.
   */
  #call<T>(body: (exports: Exports, frame: Frame) => T): T {
    const exports = (this.#exports ??= instantiate(this.#module));
    const frame = new Frame(exports);
    let stopped = false;
    try {
      return body(exports, frame);
    } catch (error) {
      if (!frame.exhausted && stopsInstance(error)) {
        stopped = true;
        this.#exports = undefined;
        this.#before = this.#last;
        new Uint8Array(exports.memory.buffer).fill(0);
      }
      throw error;
    } finally {
      if (!stopped) frame.release();
    }
  }

  /**
   * Creates a new master secret in a new session and returns the handle and the backup phrase.
   *
   * Whoever knows the backup phrase controls the accounts. It is shown to the owner once and never stored
   * or logged.
   *
   * @throws {@link CoreError} with the code 2002 if the random source fails, or 2016 if no handle is left.
   */
  createSession(): NewSession {
    return this.#call((x, f) => {
      const handle = f.alloc(4);
      const phrase = f.alloc(PHRASE_CAPACITY);
      const len = f.alloc(4);
      check(x.session_create(handle, phrase, len));
      return { handle: this.#opened(f.u32(handle)), backupPhrase: f.text(phrase, f.u32(len)) };
    });
  }

  /**
   * Restores the master secret from the backup phrase in a new session and returns its handle. The phrase
   * is in lowercase, with its words separated by single spaces.
   *
   * @throws {@link CoreError} with the code 2003 to 2009 if the phrase is not a valid backup phrase, or
   *   2016 if no handle is left.
   */
  restoreSession(backupPhrase: string): number {
    return this.#call((x, f) => {
      const bytes = utf8(backupPhrase);
      const len = bytes.length;
      const phrase = f.secret(bytes);
      const handle = f.alloc(4);
      check(x.session_restore(phrase, len, handle));
      return this.#opened(f.u32(handle));
    });
  }

  /**
   * Opens a vault with the password in a new session and returns its handle. The password is normalized to
   * Normalization Form C, as the specification of the vault requires.
   *
   * A wrong password and a damaged vault give the same error.
   *
   * @throws {@link CoreError} with the code 2011 if the vault has an unknown version, 2012 if it cannot be
   *   opened, or 2016 if no handle is left.
   */
  openVault(vault: Uint8Array, password: string): number {
    return this.#call((x, f) => {
      const v = f.input(vault);
      const bytes = utf8(password.normalize('NFC'));
      const len = bytes.length;
      const p = f.secret(bytes);
      const handle = f.alloc(4);
      check(x.session_open_vault(v, vault.length, p, len, handle));
      return this.#opened(f.u32(handle));
    });
  }

  /**
   * Writes the master secret of a session to a new vault of 104 bytes with the password.
   *
   * Core does not check the strength of the password. Whoever gets the vault can try passwords without a
   * limit, so the caller requires a strong one.
   *
   * @throws {@link CoreError} with the code 2002 if the random source fails, 2013 if there is not enough
   *   memory, 2015 if the session is not open, or 3001 for an invalid handle.
   */
  writeVault(handle: number, password: string): Uint8Array {
    return this.#call((x, f) => {
      const bytes = utf8(password.normalize('NFC'));
      const len = bytes.length;
      const p = f.secret(bytes);
      const out = f.alloc(VAULT_LEN);
      check(x.session_write_vault(this.#own(handle), p, len, out));
      return f.read(out, VAULT_LEN);
    });
  }

  /**
   * Closes a session and erases its master secret.
   *
   * @throws {@link CoreError} with the code 2015 if the session is not open, or 3001 for an invalid
   *   handle.
   */
  closeSession(handle: number): void {
    this.#call((x) => check(x.session_close(this.#own(handle))));
  }

  /**
   * Closes every session and erases the master secrets. Core has no clock, so the caller closes sessions
   * when the wallet locks and after inactivity.
   */
  closeAllSessions(): void {
    this.#call((x) => check(x.session_close_all()));
  }

  /**
   * Derives the public keys of an account key of a session.
   *
   * @throws {@link CoreError} with the code 2002 if the random source fails, 2015 if the session is not
   *   open, or 3001 for an invalid handle or key.
   */
  accountPublicKey(handle: number, key: AccountKeyId): AccountPublicKey {
    return this.#call((x, f) => {
      const mldsa = f.alloc(MLDSA_PUBLIC_KEY_LEN);
      const p256 = f.alloc(P256_PUBLIC_KEY_LEN);
      const commitment = f.alloc(32);
      check(
        x.session_account_public_key(
          this.#own(handle),
          u64(key.chainId),
          u32(key.accountIndex),
          u32(key.keyIndex),
          mldsa,
          p256,
          commitment,
        ),
      );
      return {
        mldsaPublicKey: f.read(mldsa, MLDSA_PUBLIC_KEY_LEN),
        p256PublicKey: f.read(p256, P256_PUBLIC_KEY_LEN),
        commitment: f.read(commitment, 32),
      };
    });
  }

  /**
   * Signs a user operation with an account key of a session and returns the signature field. The account
   * is the `sender` of the operation, and `entryPoint` is the address of the EntryPoint, 20 bytes.
   *
   * Core does not show or check what it signs. The caller shows the content to the owner and gets a
   * confirmation first. The purpose `configuration` is used only for functions that change the account.
   *
   * @throws {@link CoreError} with the code 1001 to 1003 if the operation cannot be encoded, 2002 if the
   *   random source fails, 2014 if the signature does not verify and is withheld, 2015 if the session is
   *   not open, or 3001 for an invalid handle, key or purpose.
   */
  signOperation(
    handle: number,
    key: AccountKeyId,
    purpose: OperationPurpose,
    entryPoint: Uint8Array,
    operation: UserOperation,
  ): Uint8Array {
    return this.#call((x, f) => {
      const code = purposeCode(purpose);
      const e = f.fixed(entryPoint, ADDRESS_LEN);
      const op = operationBuffers(f, operation);
      const field = f.alloc(FIELD_CAPACITY);
      const len = f.alloc(4);
      check(
        x.session_sign_operation(
          this.#own(handle),
          u64(key.chainId),
          u32(key.accountIndex),
          u32(key.keyIndex),
          code,
          e,
          ...op,
          field,
          len,
        ),
      );
      return f.read(field, f.u32(len));
    });
  }

  /**
   * Signs the 32 byte hash that an application passes to `isValidSignature` of ERC-1271, for the account
   * (20 bytes), with an account key of a session, and returns the signature field.
   *
   * Core does not show or check what it signs. The caller shows the content to the owner and gets a
   * confirmation first. The caller computes the hash from the content itself. The signature is not
   * stronger than the collision resistance of that hash, as described in decision 0023.
   *
   * @throws {@link CoreError} with the code 1001 for a wrong length, 2002 if the random source fails, 2014
   *   if the signature does not verify and is withheld, 2015 if the session is not open, or 3001 for an
   *   invalid handle or key.
   */
  signMessage(handle: number, key: AccountKeyId, account: Uint8Array, hash: Uint8Array): Uint8Array {
    return this.#call((x, f) => {
      const a = f.fixed(account, ADDRESS_LEN);
      const h = f.fixed(hash, 32);
      const field = f.alloc(FIELD_CAPACITY);
      const len = f.alloc(4);
      check(
        x.session_sign_message(
          this.#own(handle),
          u64(key.chainId),
          u32(key.accountIndex),
          u32(key.keyIndex),
          a,
          h,
          field,
          len,
        ),
      );
      return f.read(field, f.u32(len));
    });
  }

  /**
   * Creates a new recovery phrase and returns it with its recovery key.
   *
   * Whoever knows the recovery phrase can start the recovery of the account. It is shown to the owner
   * once, kept apart from the backup phrase and never stored or logged.
   *
   * @throws {@link CoreError} with the code 2002 if the random source fails.
   */
  createRecoveryPhrase(): NewRecoveryPhrase {
    return this.#call((x, f) => {
      const phrase = f.alloc(PHRASE_CAPACITY);
      const len = f.alloc(4);
      const key = f.alloc(RECOVERY_PUBLIC_KEY_LEN);
      check(x.recovery_create(phrase, len, key));
      return { recoveryPhrase: f.text(phrase, f.u32(len)), recoveryKey: f.read(key, RECOVERY_PUBLIC_KEY_LEN) };
    });
  }

  /**
   * Derives the recovery key from the recovery phrase in one call, as set in decision 0075.
   *
   * @throws {@link CoreError} with the code 2003 to 2008 or 2010 if the phrase is not a valid recovery
   *   phrase.
   */
  recoveryPublicKey(recoveryPhrase: string): Uint8Array {
    return this.#call((x, f) => {
      const bytes = utf8(recoveryPhrase);
      const len = bytes.length;
      const phrase = f.secret(bytes);
      const key = f.alloc(RECOVERY_PUBLIC_KEY_LEN);
      check(x.recovery_public_key(phrase, len, key));
      return f.read(key, RECOVERY_PUBLIC_KEY_LEN);
    });
  }

  /**
   * Signs a recovery request with the recovery phrase in one call, as set in decision 0075, and returns
   * the SLH-DSA signature of 16,224 bytes. `newKey` is the key commitment of the new account key.
   *
   * The request gives control of the account to the new key. The caller derives `newKey` from a key of the
   * owner and reads the counter from the account.
   *
   * @throws {@link CoreError} with the code 1001 for a wrong length, 2002 if the random source fails, 2003
   *   to 2008 or 2010 if the phrase is not a valid recovery phrase, 2014 if the signature does not verify
   *   and is withheld, or 3001 for an invalid chain ID or counter.
   */
  signRecoveryRequest(
    recoveryPhrase: string,
    chainId: bigint,
    account: Uint8Array,
    counter: bigint,
    newKey: Uint8Array,
  ): Uint8Array {
    return this.#call((x, f) => {
      const a = f.fixed(account, ADDRESS_LEN);
      const k = f.fixed(newKey, 32);
      const bytes = utf8(recoveryPhrase);
      const len = bytes.length;
      const phrase = f.secret(bytes);
      const signature = f.alloc(RECOVERY_SIGNATURE_LEN);
      check(x.recovery_sign(phrase, len, u64(chainId), a, u64(counter), k, signature));
      return f.read(signature, RECOVERY_SIGNATURE_LEN);
    });
  }

  /**
   * Computes the key commitment of an ML-DSA-65 public key and a P-256 public key.
   *
   * @throws {@link CoreError} with the code 1001 for a wrong length, or 1004 if the P-256 public key is
   *   not valid.
   */
  keyCommitment(mldsaPublicKey: Uint8Array, p256PublicKey: Uint8Array): Uint8Array {
    return this.#call((x, f) => {
      const m = f.fixed(mldsaPublicKey, MLDSA_PUBLIC_KEY_LEN);
      const p = f.fixed(p256PublicKey, P256_PUBLIC_KEY_LEN);
      const out = f.alloc(32);
      check(x.key_commitment(m, p, out));
      return f.read(out, 32);
    });
  }

  /**
   * Reads a signature field and returns the key commitment of the keys it contains. It does not verify the
   * signature.
   *
   * @throws {@link CoreError} with the code 1001, 1004, 1005 or 1006 if the field cannot be read.
   */
  fieldCommitment(field: Uint8Array): Uint8Array {
    return this.#call((x, f) => {
      const s = f.input(field);
      const out = f.alloc(32);
      check(x.field_commitment(s, field.length, out));
      return f.read(out, 32);
    });
  }

  /**
   * Reads what a user operation does, what it can cost and who pays, so that an application can show it
   * before signing. The result does not say whether the operation will succeed.
   *
   * @throws {@link CoreError} with the code 1001 for a wrong length of a field, or 1010 if the operation
   *   does not call a function of an account in the strict encoding of Solidity or its numbers are too
   *   large.
   */
  operationContent(operation: UserOperation): OperationContent {
    return this.#call((x, f) => {
      const op = operationBuffers(f, operation);
      const [, , , callData, callDataLen] = op;
      const head = f.alloc(CONTENT_LEN);
      const calls = f.alloc(callDataLen);
      const count = f.alloc(4);
      check(x.operation_content(...op, head, calls, count));
      return readContent(f.read(head, CONTENT_LEN), f.read(calls, CALL_LEN * f.u32(count)), f.read(callData, callDataLen));
    });
  }

  /**
   * Verifies the signature field of a user operation against the key commitment and the ML-DSA-65 public
   * key of the account. Returns only if the signature is valid.
   *
   * The commitment is read from the account. The public key may come from any source, because it is
   * checked against the commitment.
   *
   * @throws {@link CoreError} with the code 1001 to 1009 if the operation cannot be encoded, the field
   *   cannot be read or the signature is not valid, or 3001 for an invalid purpose or chain ID.
   */
  verifyOperation(
    field: Uint8Array,
    commitment: Uint8Array,
    mldsaPublicKey: Uint8Array,
    purpose: OperationPurpose,
    chainId: bigint,
    entryPoint: Uint8Array,
    operation: UserOperation,
  ): void {
    this.#call((x, f) => {
      const code = purposeCode(purpose);
      const s = f.input(field);
      const c = f.fixed(commitment, 32);
      const m = f.fixed(mldsaPublicKey, MLDSA_PUBLIC_KEY_LEN);
      const e = f.fixed(entryPoint, ADDRESS_LEN);
      const op = operationBuffers(f, operation);
      check(x.verify_operation(s, field.length, c, m, code, u64(chainId), e, ...op));
    });
  }

  /**
   * Verifies the signature field of an ERC-1271 message hash for the account. Returns only if the
   * signature is valid.
   *
   * The commitment is read from the account. The public key may come from any source, because it is
   * checked against the commitment.
   *
   * @throws {@link CoreError} with the code 1001 or 1004 to 1009 if the field cannot be read or the
   *   signature is not valid, or 3001 for an invalid chain ID.
   */
  verifyMessage(
    field: Uint8Array,
    commitment: Uint8Array,
    mldsaPublicKey: Uint8Array,
    chainId: bigint,
    account: Uint8Array,
    hash: Uint8Array,
  ): void {
    this.#call((x, f) => {
      const s = f.input(field);
      const c = f.fixed(commitment, 32);
      const m = f.fixed(mldsaPublicKey, MLDSA_PUBLIC_KEY_LEN);
      const a = f.fixed(account, ADDRESS_LEN);
      const h = f.fixed(hash, 32);
      check(x.verify_message(s, field.length, c, m, u64(chainId), a, h));
    });
  }

  /**
   * Verifies the signature of a recovery request with the recovery key. Returns only if the signature is
   * valid.
   *
   * The recovery key and the counter must be those of the account, which checks its own state in addition.
   *
   * @throws {@link CoreError} with the code 1001 for a wrong length, 1009 if the signature is not valid,
   *   or 3001 for an invalid chain ID or counter.
   */
  verifyRecoveryRequest(
    recoveryKey: Uint8Array,
    chainId: bigint,
    account: Uint8Array,
    counter: bigint,
    newKey: Uint8Array,
    signature: Uint8Array,
  ): void {
    this.#call((x, f) => {
      const r = f.fixed(recoveryKey, RECOVERY_PUBLIC_KEY_LEN);
      const a = f.fixed(account, ADDRESS_LEN);
      const k = f.fixed(newKey, 32);
      const s = f.input(signature);
      check(x.verify_recovery_request(r, u64(chainId), a, u64(counter), k, s, signature.length));
    });
  }

  /**
   * Computes the identifier of a recovery key in the event `RecoveryKeySet`.
   *
   * @throws {@link CoreError} with the code 1001 for a wrong length.
   */
  recoveryKeyId(recoveryKey: Uint8Array): Uint8Array {
    return this.#call((x, f) => {
      const r = f.fixed(recoveryKey, RECOVERY_PUBLIC_KEY_LEN);
      const out = f.alloc(32);
      check(x.recovery_key_id(r, out));
      return f.read(out, 32);
    });
  }

  /**
   * Computes the salt of the address of an account, with or without a recovery key.
   *
   * @throws {@link CoreError} with the code 1001 for a wrong length.
   */
  accountSalt(commitment: Uint8Array, recoveryKey?: Uint8Array): Uint8Array {
    return this.#call((x, f) => {
      const c = f.fixed(commitment, 32);
      const r = recoveryKey === undefined ? 0 : f.fixed(recoveryKey, RECOVERY_PUBLIC_KEY_LEN);
      const out = f.alloc(32);
      check(x.account_salt(c, r, out));
      return f.read(out, 32);
    });
  }

  /**
   * Computes the address of a contract that `deployer` creates with `CREATE2`, as defined in EIP-1014.
   *
   * @throws {@link CoreError} with the code 1001 for a wrong length.
   */
  create2Address(deployer: Uint8Array, salt: Uint8Array, initCodeHash: Uint8Array): Uint8Array {
    return this.#call((x, f) => {
      const d = f.fixed(deployer, ADDRESS_LEN);
      const s = f.fixed(salt, 32);
      const h = f.fixed(initCodeHash, 32);
      const out = f.alloc(ADDRESS_LEN);
      check(x.create2_address(d, s, h, out));
      return f.read(out, ADDRESS_LEN);
    });
  }
}
