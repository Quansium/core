// Checks and encodings that the tests of the wrapper share.

import { CoreError } from '../dist/index.js';

export const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
export const bytes = (text) => Uint8Array.from(text.replace(/^0x/, '').match(/../g) ?? [], (pair) => parseInt(pair, 16));

export function ok(condition, message = 'assertion failed') {
  if (!condition) throw new Error(message);
}

export function equal(actual, expected) {
  if (actual !== expected) throw new Error(`expected ${String(expected)}, got ${String(actual)}`);
}

export function same(actual, expected) {
  equal(hex(actual), hex(expected));
}

export function throwsCode(body, code) {
  try {
    body();
  } catch (error) {
    if (error instanceof CoreError && error.code === code) return;
    throw new Error(`expected CoreError ${code}, got ${error}`);
  }
  throw new Error(`expected CoreError ${code}, nothing was thrown`);
}
