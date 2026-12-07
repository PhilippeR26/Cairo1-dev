// SPDX-License-Identifier: MIT
// See THIRD_PARTY_NOTICES.md.

pub trait SlhDsaSignatureVerifier {
    fn verify(message_hash: felt252, public_key: Span<felt252>, signature: Span<felt252>) -> bool;

    /// Checks the key encoding only, not its ownership.
    fn is_valid_public_key(public_key: Span<felt252>) -> bool;
}

/// 2 felts (`PK.seed`, `PK.root`), each below 2^128, not both zero. Never panics.
pub fn is_valid_slh_dsa_public_key(public_key: Span<felt252>) -> bool {
    if public_key.len() != 2 {
        return false;
    }
    let seed: u128 = match (*public_key.at(0)).try_into() {
        Some(value) => value,
        None => { return false; },
    };
    let root: u128 = match (*public_key.at(1)).try_into() {
        Some(value) => value,
        None => { return false; },
    };
    seed != 0 || root != 0
}
