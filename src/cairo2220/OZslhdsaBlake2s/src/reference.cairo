//! The reference verifier: Bramble's SLH-DSA-BLAKE2s-128s verifier, unchanged, behind this
//! package's trait. The tests compare the optimized verifier with it, and the reference account
//! class uses it for the gas comparison.

pub mod bramble;
pub mod pq_interface;

use crate::reference::bramble::SlhDsaBlake2s128sVerifier;
use crate::signature_verifier::{SlhDsaSignatureVerifier, is_valid_slh_dsa_public_key};

/// Bramble's verifier, through the trait of this package's account component.
pub impl SlhDsaBlake2sReferenceVerifier of SlhDsaSignatureVerifier {
    fn verify(message_hash: felt252, public_key: Span<felt252>, signature: Span<felt252>) -> bool {
        SlhDsaBlake2s128sVerifier::verify(message_hash, public_key, signature)
    }

    fn is_valid_public_key(public_key: Span<felt252>) -> bool {
        is_valid_slh_dsa_public_key(public_key)
    }
}
