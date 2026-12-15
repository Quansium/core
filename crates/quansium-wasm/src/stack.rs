//! Erasure of the stack after operations with secrets.
//!
//! The secret types and the backends erase their variables when they are dropped. The compiler also keeps
//! copies that no type owns: values that were moved or returned, and temporary values of the backends. They
//! stay in the part of the stack that the operation used. In WebAssembly this part belongs to the linear
//! memory, so it is overwritten after each operation, as required by CORE-102. The test `memory.test.mjs` of
//! the TypeScript package searches the memory of the module after every operation.

use core::hint::black_box;
use zeroize::Zeroize;

/// Bytes that are erased. The deepest operation, signing, uses 267 KB in the module, and the stack has 1 MiB.
const ERASED: usize = 384 * 1_024;

/// Runs `operation` and erases the stack that it used.
pub(crate) fn erased<T>(operation: impl FnOnce() -> T) -> T {
    let result = run(operation);
    erase();
    result
}

/// Runs `operation` in a frame of its own, below the caller, where [`erase`] reaches it.
#[inline(never)]
fn run<T>(operation: impl FnOnce() -> T) -> T {
    operation()
}

/// Overwrites the stack below the caller with zeros.
#[inline(never)]
fn erase() {
    let mut area = [0u64; ERASED / size_of::<u64>()];
    area.zeroize();
    black_box(&area);
}

#[cfg(test)]
mod tests {
    #[test]
    fn returns_the_result() {
        assert_eq!(super::erased(|| 7), 7);
    }
}
