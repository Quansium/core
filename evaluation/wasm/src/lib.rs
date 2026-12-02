//! Exports of one candidate per algorithm for WebAssembly.
//!
//! The host allocates buffers with `buffer` and passes pointers. Sizes are fixed by the
//! algorithms. Functions return 1 on success and 0 otherwise.

// Raw pointers from the host are the foreign function boundary of this crate.
#![allow(clippy::missing_safety_doc)]

use std::slice;

/// Allocates a buffer of `len` bytes that lives until the module is dropped.
#[unsafe(no_mangle)]
pub extern "C" fn buffer(len: usize) -> *mut u8 {
    Box::leak(vec![0u8; len].into_boxed_slice()).as_mut_ptr()
}

unsafe fn input<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    unsafe { slice::from_raw_parts(ptr, len) }
}

unsafe fn output(ptr: *mut u8, data: &[u8]) {
    unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len()) }
}

#[cfg(any(
    feature = "ml-dsa",
    feature = "fips204",
    feature = "libcrux-ml-dsa",
    feature = "ml-kem",
    feature = "fips203",
    feature = "libcrux-ml-kem"
))]
unsafe fn array<const N: usize>(ptr: *const u8) -> [u8; N] {
    unsafe { input(ptr, N) }.try_into().expect("length is fixed")
}

#[cfg(any(feature = "ml-dsa", feature = "fips204", feature = "libcrux-ml-dsa"))]
mod mldsa {
    use super::*;
    use quansium_evaluation::mldsa::{PRIVATE_KEY_BYTES, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, candidates};

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mldsa_keygen(seed: *const u8, pk: *mut u8, sk: *mut u8) -> u32 {
        let (public, private) = candidates()[0].keygen(&unsafe { array(seed) });
        unsafe {
            output(pk, &public);
            output(sk, &private);
        }
        1
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mldsa_sign(
        sk: *const u8,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        rnd: *const u8,
        sig: *mut u8,
    ) -> u32 {
        let result = unsafe {
            candidates()[0].sign(
                input(sk, PRIVATE_KEY_BYTES),
                input(msg, msg_len),
                input(ctx, ctx_len),
                &array(rnd),
            )
        };
        match result {
            Some(signature) => {
                unsafe { output(sig, &signature) };
                1
            }
            None => 0,
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mldsa_verify(
        pk: *const u8,
        msg: *const u8,
        msg_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        sig: *const u8,
    ) -> u32 {
        unsafe {
            candidates()[0].verify(
                input(pk, PUBLIC_KEY_BYTES),
                input(msg, msg_len),
                input(ctx, ctx_len),
                input(sig, SIGNATURE_BYTES),
            ) as u32
        }
    }
}

#[cfg(any(feature = "ml-kem", feature = "fips203", feature = "libcrux-ml-kem"))]
mod mlkem {
    use super::*;
    use quansium_evaluation::mlkem::{
        CIPHERTEXT_BYTES, DECAPSULATION_KEY_BYTES, ENCAPSULATION_KEY_BYTES, candidates,
    };

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mlkem_keygen(d: *const u8, z: *const u8, ek: *mut u8, dk: *mut u8) -> u32 {
        let (public, private) = candidates()[0].keygen(&unsafe { array(d) }, &unsafe { array(z) });
        unsafe {
            output(ek, &public);
            output(dk, &private);
        }
        1
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mlkem_encaps(ek: *const u8, m: *const u8, c: *mut u8, k: *mut u8) -> u32 {
        let result = candidates()[0].encaps(unsafe { input(ek, ENCAPSULATION_KEY_BYTES) }, &unsafe {
            array(m)
        });
        match result {
            Some((ciphertext, key)) => {
                unsafe {
                    output(c, &ciphertext);
                    output(k, &key);
                }
                1
            }
            None => 0,
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mlkem_decaps(dk: *const u8, c: *const u8, k: *mut u8) -> u32 {
        let result =
            unsafe { candidates()[0].decaps(input(dk, DECAPSULATION_KEY_BYTES), input(c, CIPHERTEXT_BYTES)) };
        match result {
            Some(key) => {
                unsafe { output(k, &key) };
                1
            }
            None => 0,
        }
    }
}

#[cfg(any(feature = "slh-dsa", feature = "fips205"))]
mod slhdsa {
    use super::*;
    use quansium_evaluation::slhdsa::{N, PRIVATE_KEY_BYTES, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, candidates};

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn slhdsa_keygen(seeds: *const u8, pk: *mut u8, sk: *mut u8) -> u32 {
        let seeds = unsafe { input(seeds, 3 * N) };
        let part = |i: usize| -> [u8; N] { seeds[i * N..(i + 1) * N].try_into().expect("n bytes") };
        let (public, private) = candidates()[0].keygen(&part(0), &part(1), &part(2));
        unsafe {
            output(pk, &public);
            output(sk, &private);
        }
        1
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn slhdsa_sign(sk: *const u8, msg: *const u8, msg_len: usize, sig: *mut u8) -> u32 {
        let result =
            unsafe { candidates()[0].sign(input(sk, PRIVATE_KEY_BYTES), input(msg, msg_len), &[], None) };
        match result {
            Some(signature) => {
                unsafe { output(sig, &signature) };
                1
            }
            None => 0,
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn slhdsa_verify(
        pk: *const u8,
        msg: *const u8,
        msg_len: usize,
        sig: *const u8,
    ) -> u32 {
        unsafe {
            candidates()[0].verify(
                input(pk, PUBLIC_KEY_BYTES),
                input(msg, msg_len),
                &[],
                input(sig, SIGNATURE_BYTES),
            ) as u32
        }
    }
}

#[cfg(feature = "symmetric")]
mod symmetric {
    use super::*;
    use quansium_evaluation::classic;

    /// Argon2id with the parameters of decision 0026: 64 MiB, 3 passes, 4 lanes.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn vault_key(
        password: *const u8,
        password_len: usize,
        salt: *const u8,
        out: *mut u8,
    ) -> u32 {
        let key = classic::argon2id(&classic::Argon2Input {
            password: unsafe { input(password, password_len) },
            salt: unsafe { input(salt, 16) },
            secret: &[],
            data: &[],
            memory_kib: 65536,
            passes: 3,
            lanes: 4,
            length: 32,
        });
        match key {
            Some(key) => {
                unsafe { output(out, &key) };
                1
            }
            None => 0,
        }
    }
}
