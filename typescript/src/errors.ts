/**
 * Messages of the error codes of Core. Up to the code 3001 they are the messages of the Rust crates, and a
 * test of `quansium-wasm` checks that both agree. The others belong to functions of this package alone.
 */
export const MESSAGES: Readonly<Record<number, string>> = {
  1001: 'the byte string has the wrong length',
  1002: 'a field of the user operation is too long to be encoded',
  1003: 'the paymaster signature length does not fit into paymasterAndData',
  1004: 'the public key is not valid',
  1005: 'the version of the format is not supported',
  1006: 'the signature is not encoded as its specification requires',
  1007: 'the keys in the signature do not match the key commitment',
  1008: 'the expanded key in the signature does not belong to the public key',
  1009: 'the signature is not valid',
  1010: 'the content of the user operation cannot be read',
  2001: 'a cryptographic backend failed',
  2002: 'the random source failed',
  2003: 'the phrase is a BIP-39 phrase of another wallet',
  2004: 'the phrase does not have 25 words',
  2005: 'a word of the phrase is not in the word list',
  2006: 'the phrase has an unknown version',
  2007: 'the checksum of the phrase does not match, a word may be mistyped',
  2008: 'the phrase is valid as both a backup phrase and a recovery phrase',
  2009: 'a recovery phrase was given where a backup phrase is expected',
  2010: 'a backup phrase was given where a recovery phrase is expected',
  2011: 'the vault has an unknown version',
  2012: 'the vault cannot be opened, the password is wrong or the vault is damaged',
  2013: 'there is not enough memory for Argon2id',
  2014: 'the signature did not pass verification and was withheld',
  2015: 'the session is not open',
  2016: 'the instance has no session handles left',
  3001: 'an argument of the call is not valid',
  3002: 'the prepared operation differs from the request',
  3003: 'the response holds no prepared operation',
  3004: 'the gas of the prepared operation can cost more than allowed',
};

/** An error of Core, with the same numeric code as in Rust. */
export class CoreError extends Error {
  /** The stable numeric code of the error. */
  readonly code: number;

  constructor(code: number) {
    super(MESSAGES[code] ?? `unknown error ${code}`);
    this.name = 'CoreError';
    this.code = code;
  }
}
