// Bramble's verifier, copied unchanged, through the adapter SlhDsaBlake2sReferenceVerifier. It
// accepts Bramble's three fixtures and refuses tampered or malformed data. The tampered positions
// are those of Bramble's tests/bench.cairo.

use oz_slh_dsa_blake2s::reference::SlhDsaBlake2sReferenceVerifier;
use oz_slh_dsa_blake2s::reference::bramble::fixtures::{
    message, message_2, public_key, public_key_2, signature, signature_2,
};
use crate::bramble_worst::{worst_message, worst_signature};
use crate::utils::{
    MAX_U128, TWO_POW_128, add_at, first_felts, replace_at, swap_at, with_extra_zero, zeros,
};

fn verify(message_hash: felt252, public_key: Array<felt252>, signature: Array<felt252>) -> bool {
    SlhDsaBlake2sReferenceVerifier::verify(message_hash, public_key.span(), signature.span())
}

#[test]
fn test_reference_accepts_bramble_fixtures() {
    assert!(verify(message(), public_key(), signature()));
    assert!(verify(message_2(), public_key_2(), signature_2()));
    assert!(verify(worst_message(), public_key(), worst_signature()));
}

#[test]
fn test_reference_rejects_other_message() {
    assert!(!verify(message() + 1, public_key(), signature()));
    assert!(!verify(message_2(), public_key(), signature()));
}

#[test]
fn test_reference_rejects_tampered_sections() {
    let sig = signature();
    // R; FORS secrets of trees 0 and 13; first authentication node of tree 0 and last of tree 7;
    // first and last WOTS values of layer 0; first authentication node of layer 3; first WOTS
    // value of the top layer; the last felt.
    for i in array![0_u32, 1, 2, 104, 170, 183, 217, 350, 447, 490].span() {
        assert!(!verify(message(), public_key(), add_at(sig.span(), *i, 1)), "position {}", *i);
    }
    assert!(!verify(message(), public_key(), swap_at(sig.span(), 5, 6)));
    let pk = public_key();
    assert!(!verify(message(), add_at(pk.span(), 0, 1), signature()));
    assert!(!verify(message(), add_at(pk.span(), 1, 1), signature()));
    assert!(!verify(message(), public_key_2(), signature()));
}

#[test]
fn test_reference_rejects_malformed() {
    let sig = signature();
    assert!(!verify(message(), public_key(), array![]));
    assert!(!verify(message(), public_key(), first_felts(sig.span(), 1)));
    assert!(!verify(message(), public_key(), first_felts(sig.span(), 490)));
    assert!(!verify(message(), public_key(), with_extra_zero(sig.span())));
    assert!(!verify(message(), public_key(), zeros(1000)));
    for i in array![0_u32, 10, 183, 490].span() {
        let too_big = replace_at(sig.span(), *i, TWO_POW_128);
        assert!(!verify(message(), public_key(), too_big), "2^128 at {}", *i);
        let largest_felt = replace_at(sig.span(), *i, -1);
        assert!(!verify(message(), public_key(), largest_felt), "-1 at {}", *i);
    }
    let pk = public_key();
    assert!(!verify(message(), first_felts(pk.span(), 1), signature()));
    assert!(!verify(message(), with_extra_zero(pk.span()), signature()));
    assert!(!verify(message(), replace_at(pk.span(), 0, TWO_POW_128), signature()));
    assert!(!verify(message(), replace_at(pk.span(), 1, -1), signature()));
}

#[test]
fn test_is_valid_public_key() {
    let valid = array![
        public_key(), public_key_2(), array![MAX_U128, MAX_U128], array![0, 1], array![1, 0],
    ];
    for key in valid.span() {
        assert!(SlhDsaBlake2sReferenceVerifier::is_valid_public_key(key.span()));
    }
    // [0, 0] is refused as OZ's Falcon verifiers refuse the all-zero key.
    let invalid = array![
        array![0, 0], array![1], array![1, 2, 3], array![TWO_POW_128, 1], array![1, TWO_POW_128],
        array![-1, 1],
    ];
    for key in invalid.span() {
        assert!(!SlhDsaBlake2sReferenceVerifier::is_valid_public_key(key.span()));
    }
}
