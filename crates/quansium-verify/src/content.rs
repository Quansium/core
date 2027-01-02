//! Content of a user operation: what it does, what it can cost and who pays, read from its fields so that it
//! can be shown before signing.
//!
//! Only the encoding that the ABI specification of Solidity calls strict is accepted. A contract also
//! accepts other offsets, unused bytes and padding, and a reader that treats them in another way than the
//! contract would show something else than what the account does.

use alloc::vec::Vec;

use crate::{Address, Error, KeyCommitment, Purpose, RecoveryPublicKey, UserOperation};

const WORD: usize = 32;

const EXECUTE: [u8; 4] = [0xb6, 0x1d, 0x27, 0xf6];
const EXECUTE_BATCH: [u8; 4] = [0x34, 0xfc, 0xd5, 0xbe];
const ROTATE_ACCOUNT_KEY: [u8; 4] = [0x3d, 0x8b, 0x71, 0x1a];
const SET_RECOVERY_KEY: [u8; 4] = [0xd9, 0xa8, 0xd4, 0x8d];
const CANCEL_RECOVERY: [u8; 4] = [0x0b, 0xa2, 0x34, 0xd6];
const REQUEST_UPGRADE: [u8; 4] = [0x6b, 0x9f, 0x97, 0xef];
const CANCEL_UPGRADE: [u8; 4] = [0x55, 0xf2, 0x91, 0x66];
const REQUEST_DELAY_CHANGE: [u8; 4] = [0x59, 0x6a, 0x8d, 0x3e];
const CANCEL_DELAY_CHANGE: [u8; 4] = [0x93, 0x49, 0x42, 0xa4];
const CREATE_ACCOUNT: [u8; 4] = [0xf8, 0xa5, 0x93, 0x70];

/// Content of a user operation, see [`UserOperation::content`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationContent<'a> {
    /// What the account does.
    pub action: Action<'a>,
    /// The account that the operation creates first. `None` if `initCode` is empty.
    pub creation: Option<Creation>,
    /// Limits for gas and its price.
    pub gas: Gas,
    /// Contract that pays for the gas. `None` if the account pays.
    pub paymaster: Option<Paymaster>,
    /// Largest cost of the gas in the smallest unit of HYPE, which the EntryPoint takes in advance.
    pub max_cost: u128,
}

/// Function of the account that a user operation calls.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Action<'a> {
    /// `execute` or `executeBatch`: calls in their order, which take effect together or not at all.
    Calls(Vec<Call<'a>>),
    /// `rotateAccountKey`: the account gets another account key.
    RotateAccountKey(KeyCommitment),
    /// `setRecoveryKey`: the account gets another recovery key, or `None` if the key is removed.
    SetRecoveryKey(Option<RecoveryPublicKey>),
    /// `cancelRecovery`.
    CancelRecovery,
    /// `requestUpgrade`: the account gets another implementation after the delay.
    RequestUpgrade(Address),
    /// `cancelUpgrade`.
    CancelUpgrade,
    /// `requestDelayChange`: new delay in seconds, 32 bytes in big-endian order.
    RequestDelayChange([u8; 32]),
    /// `cancelDelayChange`.
    CancelDelayChange,
}

impl Action<'_> {
    /// Purpose that the account selects for the signature, as defined in the specification of account
    /// signatures.
    #[must_use]
    pub const fn purpose(&self) -> Purpose {
        match self {
            Self::Calls(_) => Purpose::Operation,
            _ => Purpose::Configuration,
        }
    }
}

/// Call that an account makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Call<'a> {
    /// Address that is called.
    pub target: Address,
    /// Amount of HYPE in its smallest unit, 32 bytes in big-endian order.
    pub value: [u8; 32],
    /// Data of the call, empty for a transfer.
    pub data: &'a [u8],
}

/// Creation of an account by its factory. Accept only a factory that you know, because another contract can
/// do anything with the same call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Creation {
    /// Contract that creates the account.
    pub factory: Address,
    /// Commitment to the first account key.
    pub commitment: KeyCommitment,
    /// First recovery key, if the account gets one.
    pub recovery_key: Option<RecoveryPublicKey>,
}

/// Limits for gas and its price in a user operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gas {
    /// `verificationGasLimit`.
    pub verification: u128,
    /// `callGasLimit`.
    pub call: u128,
    /// `preVerificationGas`.
    pub pre_verification: u128,
    /// `maxFeePerGas`, in the smallest unit of HYPE.
    pub max_fee: u128,
    /// `maxPriorityFeePerGas`, in the smallest unit of HYPE.
    pub max_priority_fee: u128,
}

/// Paymaster of a user operation and its limits for gas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Paymaster {
    /// Contract that pays.
    pub address: Address,
    /// `paymasterVerificationGasLimit`.
    pub verification_gas: u128,
    /// `paymasterPostOpGasLimit`.
    pub post_op_gas: u128,
}

impl<'a> UserOperation<'a> {
    /// Reads what the operation does, what it can cost and who pays.
    ///
    /// The result does not say whether the operation will succeed, and it holds no nonce.
    ///
    /// # Errors
    ///
    /// [`Error::UnreadableOperation`] if `callData` is not a call of a function of the account in the strict
    /// encoding, `initCode` is neither empty nor such a call of a factory, `paymasterAndData` is too short,
    /// or the largest cost does not fit into 128 bits.
    pub fn content(&self) -> Result<OperationContent<'a>, Error> {
        read(self).ok_or(Error::UnreadableOperation)
    }
}

fn read<'a>(operation: &UserOperation<'a>) -> Option<OperationContent<'a>> {
    let action = read_action(operation.call_data)?;
    let creation = match operation.init_code.split_first_chunk() {
        None if operation.init_code.is_empty() => None,
        None => return None,
        Some((factory, call)) => Some(read_creation(Address::new(*factory), call)?),
    };
    let paymaster = match operation.paymaster_and_data {
        [] => None,
        data => {
            let (address, rest) = data.split_first_chunk()?;
            let (verification_gas, rest) = rest.split_first_chunk()?;
            let (post_op_gas, _) = rest.split_first_chunk()?;
            Some(Paymaster {
                address: Address::new(*address),
                verification_gas: u128::from_be_bytes(*verification_gas),
                post_op_gas: u128::from_be_bytes(*post_op_gas),
            })
        }
    };
    let (verification, call) = halves(&operation.account_gas_limits)?;
    let (max_priority_fee, max_fee) = halves(&operation.gas_fees)?;
    let (0, pre_verification) = halves(&operation.pre_verification_gas)? else {
        return None;
    };
    let gas = Gas {
        verification,
        call,
        pre_verification,
        max_fee,
        max_priority_fee,
    };
    let limits = verification.checked_add(call)?.checked_add(pre_verification)?;
    let limits = match &paymaster {
        None => limits,
        Some(paymaster) => limits
            .checked_add(paymaster.verification_gas)?
            .checked_add(paymaster.post_op_gas)?,
    };
    Some(OperationContent {
        action,
        creation,
        gas,
        paymaster,
        max_cost: limits.checked_mul(max_fee)?,
    })
}

/// The two numbers of 16 bytes in a word.
fn halves(word: &[u8; WORD]) -> Option<(u128, u128)> {
    let (high, low) = word.split_first_chunk()?;
    Some((
        u128::from_be_bytes(*high),
        u128::from_be_bytes(low.try_into().ok()?),
    ))
}

fn read_action(call_data: &[u8]) -> Option<Action<'_>> {
    let (selector, arguments) = call_data.split_first_chunk()?;
    let mut input = Reader(arguments);
    let action = match *selector {
        EXECUTE => Action::Calls(Vec::from([input.call()?])),
        EXECUTE_BATCH => Action::Calls(input.batch()?),
        ROTATE_ACCOUNT_KEY => Action::RotateAccountKey(KeyCommitment::from_bytes(*input.word()?)),
        SET_RECOVERY_KEY => {
            input.expect(WORD)?;
            Action::SetRecoveryKey(input.recovery_key()?)
        }
        CANCEL_RECOVERY => Action::CancelRecovery,
        REQUEST_UPGRADE => Action::RequestUpgrade(input.address()?),
        CANCEL_UPGRADE => Action::CancelUpgrade,
        REQUEST_DELAY_CHANGE => Action::RequestDelayChange(*input.word()?),
        CANCEL_DELAY_CHANGE => Action::CancelDelayChange,
        _ => return None,
    };
    input.0.is_empty().then_some(action)
}

fn read_creation(factory: Address, call: &[u8]) -> Option<Creation> {
    let (selector, arguments) = call.split_first_chunk()?;
    if *selector != CREATE_ACCOUNT {
        return None;
    }
    let mut input = Reader(arguments);
    let commitment = KeyCommitment::from_bytes(*input.word()?);
    input.expect(2 * WORD)?;
    let recovery_key = input.recovery_key()?;
    input.0.is_empty().then_some(Creation {
        factory,
        commitment,
        recovery_key,
    })
}

/// Input that has not been read yet.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn word(&mut self) -> Option<&'a [u8; WORD]> {
        let (word, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(word)
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (bytes, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(bytes)
    }

    /// A number that fits into `usize`, for lengths and offsets.
    fn number(&mut self) -> Option<usize> {
        let (high, low) = self.word()?.split_last_chunk::<8>()?;
        zeros(high)?;
        usize::try_from(u64::from_be_bytes(*low)).ok()
    }

    /// Reads an offset, which has only one value in the strict encoding.
    fn expect(&mut self, offset: usize) -> Option<()> {
        (self.number()? == offset).then_some(())
    }

    fn address(&mut self) -> Option<Address> {
        let (high, low) = self.word()?.split_last_chunk()?;
        zeros(high)?;
        Some(Address::new(*low))
    }

    /// Bytes with their length before them and zeros up to the next word after them.
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.number()?;
        let bytes = self.take(len)?;
        zeros(self.take(len.checked_next_multiple_of(WORD)?.checked_sub(len)?)?)?;
        Some(bytes)
    }

    fn recovery_key(&mut self) -> Option<Option<RecoveryPublicKey>> {
        match self.bytes()? {
            [] => Some(None),
            key => Some(Some(RecoveryPublicKey::new(key.try_into().ok()?))),
        }
    }

    fn call(&mut self) -> Option<Call<'a>> {
        let target = self.address()?;
        let value = *self.word()?;
        self.expect(3 * WORD)?;
        let data = self.bytes()?;
        Some(Call { target, value, data })
    }

    fn batch(&mut self) -> Option<Vec<Call<'a>>> {
        self.expect(WORD)?;
        let count = self.number()?;
        // The offsets count from here, and the calls follow them without a gap. Taking them first bounds
        // the count by the length of the input.
        let start = self.0.len();
        let mut offsets = Reader(self.take(count.checked_mul(WORD)?)?);
        let mut calls = Vec::new();
        for _ in 0..count {
            offsets.expect(start.checked_sub(self.0.len())?)?;
            calls.push(self.call()?);
        }
        Some(calls)
    }
}

/// Returns `None` if a byte is not zero.
fn zeros(bytes: &[u8]) -> Option<()> {
    bytes.iter().all(|&byte| byte == 0).then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::hex;
    use alloc::{format, vec};
    use sha3::{Digest, Keccak256};

    // Encoded with `cast calldata` of Foundry 1.10.1.
    const TRANSFER: &str = "b61d27f600000000000000000000000011111111111111111111111111111111111111110000000000000000000000000000000000000000000000000de0b6b3a764000000000000000000000000000000000000000000000000000000000000000000600000000000000000000000000000000000000000000000000000000000000000";
    const BATCH: &str = "34fcd5be00000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000c000000000000000000000000011111111111111111111111111111111111111110000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000006000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002222222222222222222222222222222222222222000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000600000000000000000000000000000000000000000000000000000000000000005a9059cbb01000000000000000000000000000000000000000000000000000000";
    const EMPTY_BATCH: &str = "34fcd5be00000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000";
    const ROTATE: &str = "3d8b711aabababababababababababababababababababababababababababababababab";
    const SET_RECOVERY: &str = "d9a8d48d00000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd00000000000000000000000000000000";
    const REMOVE_RECOVERY: &str = "d9a8d48d00000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000";
    const UPGRADE: &str = "6b9f97ef0000000000000000000000002222222222222222222222222222222222222222";
    const DELAY: &str = "596a8d3e0000000000000000000000000000000000000000000000000000000000015180";
    const CREATE: &str = "f8a59370abababababababababababababababababababababababababababababababab00000000000000000000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000000000000000000030cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd00000000000000000000000000000000";
    const CREATE_WITHOUT: &str = "f8a59370abababababababababababababababababababababababababababababababab00000000000000000000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000000000000000000000";

    const A: Address = Address::new([0x11; 20]);
    const B: Address = Address::new([0x22; 20]);
    const KEY: KeyCommitment = KeyCommitment::from_bytes([0xab; 32]);
    const RECOVERY: RecoveryPublicKey = RecoveryPublicKey::new([0xcd; 48]);

    fn pair(high: u128, low: u128) -> [u8; 32] {
        let mut out = [0; 32];
        out[..16].copy_from_slice(&high.to_be_bytes());
        out[16..].copy_from_slice(&low.to_be_bytes());
        out
    }

    fn operation<'a>(call_data: &'a [u8], init_code: &'a [u8], paymaster: &'a [u8]) -> UserOperation<'a> {
        UserOperation {
            sender: A,
            nonce: [0; 32],
            init_code,
            call_data,
            account_gas_limits: pair(1_000, 200),
            pre_verification_gas: pair(0, 30),
            gas_fees: pair(4, 7),
            paymaster_and_data: paymaster,
        }
    }

    fn action(call_data: &[u8]) -> Result<Action<'_>, Error> {
        operation(call_data, &[], &[])
            .content()
            .map(|content| content.action)
    }

    fn number(value: u128) -> [u8; 32] {
        pair(0, value)
    }

    /// The positions of every byte that is fixed by the encoding, so any other value is refused. The
    /// others belong to a value.
    fn changed(call_data: &[u8], values: &[(usize, usize)]) {
        for at in 0..call_data.len() {
            let mut other = call_data.to_vec();
            other[at] ^= 1;
            let same = action(&other).is_ok();
            assert_eq!(
                same,
                values.iter().any(|&(start, end)| (start..end).contains(&at)),
                "{at}"
            );
        }
    }

    #[test]
    fn identifiers_follow_from_the_names() {
        for (name, selector) in [
            ("execute(address,uint256,bytes)", EXECUTE),
            ("executeBatch((address,uint256,bytes)[])", EXECUTE_BATCH),
            ("rotateAccountKey(bytes32)", ROTATE_ACCOUNT_KEY),
            ("setRecoveryKey(bytes)", SET_RECOVERY_KEY),
            ("cancelRecovery()", CANCEL_RECOVERY),
            ("requestUpgrade(address)", REQUEST_UPGRADE),
            ("cancelUpgrade()", CANCEL_UPGRADE),
            ("requestDelayChange(uint256)", REQUEST_DELAY_CHANGE),
            ("cancelDelayChange()", CANCEL_DELAY_CHANGE),
            ("createAccount(bytes32,bytes)", CREATE_ACCOUNT),
        ] {
            assert_eq!(Keccak256::digest(name)[..4], selector, "{name}");
        }
    }

    #[test]
    fn calls_are_read() {
        let transfer = Call {
            target: A,
            value: number(1_000_000_000_000_000_000),
            data: &[],
        };
        assert_eq!(action(&hex(TRANSFER)), Ok(Action::Calls(vec![transfer])));
        let data = [0xa9, 0x05, 0x9c, 0xbb, 0x01];
        let calls = vec![
            Call {
                target: A,
                value: number(1),
                data: &[],
            },
            Call {
                target: B,
                value: number(0),
                data: &data,
            },
        ];
        let batch = hex(BATCH);
        assert_eq!(action(&batch), Ok(Action::Calls(calls)));
        assert_eq!(action(&batch).unwrap().purpose(), Purpose::Operation);
        assert_eq!(action(&hex(EMPTY_BATCH)), Ok(Action::Calls(vec![])));
    }

    #[test]
    fn changes_of_the_configuration_are_read() {
        for (call_data, expected) in [
            (ROTATE, Action::RotateAccountKey(KEY)),
            (SET_RECOVERY, Action::SetRecoveryKey(Some(RECOVERY))),
            (REMOVE_RECOVERY, Action::SetRecoveryKey(None)),
            ("0ba234d6", Action::CancelRecovery),
            (UPGRADE, Action::RequestUpgrade(B)),
            ("55f29166", Action::CancelUpgrade),
            (DELAY, Action::RequestDelayChange(number(86_400))),
            ("934942a4", Action::CancelDelayChange),
        ] {
            assert_eq!(expected.purpose(), Purpose::Configuration);
            assert_eq!(action(&hex(call_data)), Ok(expected));
        }
    }

    #[test]
    fn only_the_strict_encoding_is_read() {
        for call_data in [
            TRANSFER,
            BATCH,
            EMPTY_BATCH,
            ROTATE,
            SET_RECOVERY,
            REMOVE_RECOVERY,
            "0ba234d6",
            UPGRADE,
            "55f29166",
            DELAY,
            "934942a4",
        ] {
            let call_data = hex(call_data);
            for len in 0..call_data.len() {
                assert_eq!(
                    action(&call_data[..len]),
                    Err(Error::UnreadableOperation),
                    "{len}"
                );
            }
            for more in [1, 32] {
                let mut longer = call_data.clone();
                longer.resize(call_data.len() + more, 0);
                assert_eq!(action(&longer), Err(Error::UnreadableOperation));
            }
        }
        changed(&hex(TRANSFER), &[(16, 68)]);
        // Target and value of both calls, and the 5 bytes of data.
        let first = 4 + 4 * 32;
        let second = first + 4 * 32;
        let data = second + 4 * 32;
        changed(
            &hex(BATCH),
            &[
                (first + 12, first + 64),
                (second + 12, second + 64),
                (data, data + 5),
            ],
        );
        changed(&hex(SET_RECOVERY), &[(68, 116)]);
        changed(&hex(UPGRADE), &[(16, 36)]);
    }

    #[test]
    fn a_count_beyond_the_input_is_refused() {
        for count in [1, 2, u128::from(u32::MAX), u128::from(u64::MAX), u128::MAX] {
            let mut call_data = hex(EMPTY_BATCH);
            call_data[36..].copy_from_slice(&number(count));
            assert_eq!(action(&call_data), Err(Error::UnreadableOperation));
        }
        for len in [u128::from(u64::MAX), u128::from(u64::MAX) - 30, u128::MAX] {
            let mut call_data = hex(TRANSFER);
            call_data[100..].copy_from_slice(&number(len));
            assert_eq!(action(&call_data), Err(Error::UnreadableOperation));
        }
    }

    #[test]
    fn the_creation_is_read() {
        let call_data = hex(TRANSFER);
        let init = |call: &str| hex(&format!("{}{call}", "33".repeat(20)));
        for (call, recovery_key) in [(CREATE, Some(RECOVERY)), (CREATE_WITHOUT, None)] {
            let init_code = init(call);
            let content = operation(&call_data, &init_code, &[]).content().unwrap();
            let creation = Creation {
                factory: Address::new([0x33; 20]),
                commitment: KEY,
                recovery_key,
            };
            assert_eq!(content.creation, Some(creation));
            for len in 1..init_code.len() {
                let short = operation(&call_data, &init_code[..len], &[]);
                assert_eq!(short.content(), Err(Error::UnreadableOperation), "{len}");
            }
            let mut longer = init_code.clone();
            longer.push(0);
            assert!(operation(&call_data, &longer, &[]).content().is_err());
        }
        let init_code = init(CREATE);
        for at in 20..init_code.len() {
            let mut other = init_code.clone();
            other[at] ^= 1;
            let value = (24..56).contains(&at) || (120..168).contains(&at);
            assert_eq!(
                operation(&call_data, &other, &[]).content().is_ok(),
                value,
                "{at}"
            );
        }
    }

    #[test]
    fn the_largest_cost_is_computed() {
        let call_data = hex(TRANSFER);
        let content = operation(&call_data, &[], &[]).content().unwrap();
        let gas = Gas {
            verification: 1_000,
            call: 200,
            pre_verification: 30,
            max_fee: 7,
            max_priority_fee: 4,
        };
        assert_eq!(content.gas, gas);
        assert_eq!(content.paymaster, None);
        assert_eq!(content.max_cost, 1_230 * 7);

        let mut paymaster = vec![0x44; 20];
        paymaster.extend_from_slice(&pair(5_000, 600));
        for more in [0, 9] {
            paymaster.resize(52 + more, 0x55);
            let content = operation(&call_data, &[], &paymaster).content().unwrap();
            let expected = Paymaster {
                address: Address::new([0x44; 20]),
                verification_gas: 5_000,
                post_op_gas: 600,
            };
            assert_eq!(content.paymaster, Some(expected));
            assert_eq!(content.max_cost, 6_830 * 7);
        }
        for len in 1..52 {
            assert!(operation(&call_data, &[], &paymaster[..len]).content().is_err());
        }
    }

    #[test]
    fn a_cost_above_128_bits_is_refused() {
        let call_data = hex(TRANSFER);
        let limit = u128::MAX / 7;
        for (gas, accepted) in [(limit - 230, true), (limit - 229, false), (u128::MAX, false)] {
            let mut operation = operation(&call_data, &[], &[]);
            operation.account_gas_limits = pair(gas, 200);
            assert_eq!(operation.content().is_ok(), accepted);
        }
        let mut large = operation(&call_data, &[], &[]);
        large.pre_verification_gas = pair(1, 30);
        assert_eq!(large.content(), Err(Error::UnreadableOperation));
        let mut paymaster = vec![0x44; 20];
        for limits in [pair(u128::MAX, 0), pair(0, u128::MAX)] {
            paymaster.truncate(20);
            paymaster.extend_from_slice(&limits);
            assert!(operation(&call_data, &[], &paymaster).content().is_err());
        }
    }
}
