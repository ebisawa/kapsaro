// Copyright 2026 Satoshi Ebisawa
// SPDX-License-Identifier: Apache-2.0

//! Secure random byte helpers.

use crate::crypto::build_crypto_operation_error;
use crate::Result;
use rand::{rngs::SysRng, TryCryptoRng, TryRng};
use std::convert::Infallible;
use zeroize::Zeroizing;

const OS_RNG_ERROR_MESSAGE: &str = "OS random number generation failed";

/// Fill a buffer with cryptographically secure random bytes from the OS.
pub(crate) fn fill_random_bytes(bytes: &mut [u8]) -> Result<()> {
    SysRng
        .try_fill_bytes(bytes)
        .map_err(|_| build_crypto_operation_error(OS_RNG_ERROR_MESSAGE))
}

/// Generate a fixed-size random byte array.
pub(crate) fn generate_random_array<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    fill_random_bytes(&mut bytes)?;
    Ok(bytes)
}

/// Generate a fixed-size random byte array wrapped in `Zeroizing`.
pub(crate) fn generate_secret_array<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0u8; N]);
    fill_random_bytes(bytes.as_mut())?;
    Ok(bytes)
}

/// Return the OS RNG handle for callers that draw their own randomness
/// directly, such as hedged signing.
pub(crate) fn os_crypto_rng() -> SysRng {
    SysRng
}

/// Build the OS-backed RNG handed to an HPKE sender setup.
///
/// `N` is the exact number of random bytes the KEM encapsulation draws:
/// 32 for X25519 and 64 for X-Wing.
pub(crate) fn hpke_sender_setup_rng<const N: usize>() -> Result<BufferedCryptoRng<N>> {
    Ok(BufferedCryptoRng::new(generate_secret_array::<N>()?))
}

pub(crate) struct BufferedCryptoRng<const N: usize> {
    bytes: Zeroizing<[u8; N]>,
    position: usize,
    invalid_consumption: bool,
}

impl<const N: usize> BufferedCryptoRng<N> {
    fn new(bytes: Zeroizing<[u8; N]>) -> Self {
        Self {
            bytes,
            position: 0,
            invalid_consumption: false,
        }
    }

    /// Build an RNG that replays the given bytes, for deterministic known-answer tests.
    #[cfg(test)]
    pub(crate) fn from_fixed_bytes(bytes: [u8; N]) -> Self {
        Self::new(Zeroizing::new(bytes))
    }

    pub(crate) fn ensure_consumed_exactly(self) -> Result<()> {
        if self.invalid_consumption || self.position != N {
            return Err(build_crypto_operation_error(
                "HPKE sender RNG consumed unexpected randomness",
            ));
        }
        Ok(())
    }

    fn remaining(&self) -> usize {
        N.saturating_sub(self.position)
    }

    fn mark_invalid(&mut self) {
        self.invalid_consumption = true;
    }
}

impl<const N: usize> TryRng for BufferedCryptoRng<N> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Infallible> {
        self.mark_invalid();
        Ok(0)
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Infallible> {
        self.mark_invalid();
        Ok(0)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), Infallible> {
        if dest.len() > self.remaining() {
            self.mark_invalid();
            dest.fill(0);
            return Ok(());
        }

        let end = self.position + dest.len();
        dest.copy_from_slice(&self.bytes[self.position..end]);
        self.position = end;
        Ok(())
    }
}

impl<const N: usize> TryCryptoRng for BufferedCryptoRng<N> {}

#[cfg(test)]
#[path = "../../tests/unit/internal/crypto_rng_internal_test.rs"]
mod crypto_rng_internal_test;
