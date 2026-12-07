// SPDX-License-Identifier: MIT
// OpenZeppelin Contracts for Cairo v4.0.1 (account/src/falcon_512/verifier.cairo)
// Copyright (c) 2021-2026 Zeppelin Group Ltd
// Origin: https://github.com/OpenZeppelin/cairo-contracts, tag v4.1.0-rc.0, commit
// 37b0ce066755a68ee7af44bccb746d02cb0da8a9, file packages/account/src/falcon_512/verifier.cairo.
// See THIRD_PARTY_NOTICES.md.
// Changes: the trait `Falcon512SignatureVerifier` is renamed `SlhDsaSignatureVerifier`; its doc
// comments name SLH-DSA and its 2-felt key; added `is_valid_slh_dsa_public_key`, the key rule that
// both verifiers of this package share.

/// Verification strategy used by `SlhDsaAccountComponent`.
pub trait SlhDsaSignatureVerifier {
    /// Returns whether `signature` authenticates `message_hash` under `public_key`.
    fn verify(message_hash: felt252, public_key: Span<felt252>, signature: Span<felt252>) -> bool;

    /// Returns whether the public key has the required encoding: 2 felts, each below 2^128.
    /// Supplied strategies also reject the all-zero key; this check does not prove key ownership.
    fn is_valid_public_key(public_key: Span<felt252>) -> bool;
}

/// Returns whether `public_key` is a valid SLH-DSA public key: exactly 2 felts (`PK.seed`, then
/// `PK.root`), each below 2^128, not both zero. It never panics.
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
