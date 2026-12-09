// The verifier against the reference data: it accepts every signature of the scheme's source
// code, and refuses changed signatures, other keys or messages, bad lengths and ranges, the
// source's own transaction context, and the other BLAKE2s scheme.

use oz_slh_blake2s_128s::verifier::SlhBlake2s128sVerifier;
use crate::reference_data::{
    accept_hash_a_to_b, accept_hash_migration, acceptance_a_over_a_to_b, acceptance_b,
    acceptance_migration_a, extra_messages, extra_public_keys, extra_signatures, msg,
    other_scheme_msg, other_scheme_public_key, other_scheme_signature, outside_execution_hash,
    outside_execution_signature_b, public_key_a, public_key_b, signature_a, signature_b,
    signature_foreign_context_a, signature_max_a, signature_randomized_a, signature_zero_a,
};
use crate::utils::{
    MAX_U128, TWO_POW_128, add_at, first_felts, flip_word_bit, replace_at, with_extra_zero,
};

fn verify(message_hash: felt252, public_key: Array<felt252>, signature: Array<felt252>) -> bool {
    SlhBlake2s128sVerifier::verify(message_hash, public_key.span(), signature.span())
}

#[test]
fn test_accepts_reference_signatures() {
    assert!(verify(msg(), public_key_a(), signature_a()));
    assert!(verify(msg(), public_key_b(), signature_b()));
    assert!(verify(accept_hash_a_to_b(), public_key_b(), acceptance_b()));
    assert!(verify(accept_hash_a_to_b(), public_key_a(), acceptance_a_over_a_to_b()));
    assert!(verify(accept_hash_migration(), public_key_a(), acceptance_migration_a()));
    assert!(verify(outside_execution_hash(), public_key_b(), outside_execution_signature_b()));
    assert!(verify(0, public_key_a(), signature_zero_a()));
    assert!(verify(-1, public_key_a(), signature_max_a()));
    assert!(verify(msg(), public_key_a(), signature_randomized_a()));
    let messages = extra_messages();
    let keys = extra_public_keys();
    let signatures = extra_signatures();
    for i in 0..messages.len() {
        let valid = SlhBlake2s128sVerifier::verify(
            *messages.at(i), keys.at(i).span(), signatures.at(i).span(),
        );
        assert!(valid, "extra {}", i);
    }
}

#[test]
fn test_rejects_changed_signatures() {
    let sig = signature_a();
    // One felt changed in R, a FORS secret, a FORS node, a WOTS value, an XMSS node, the last.
    for i in array![0_u32, 1, 2, 183, 350, 490].span() {
        assert!(!verify(msg(), public_key_a(), add_at(sig.span(), *i, 1)), "felt {}", *i);
    }
    // One bit flipped in each word of a WOTS value of layer 0.
    for word in 0..4_u32 {
        let changed = flip_word_bit(sig.span(), 200, word);
        assert!(!verify(msg(), public_key_a(), changed), "word {}", word);
    }
}

#[test]
fn test_rejects_wrong_key_or_message() {
    assert!(!verify(msg() + 1, public_key_a(), signature_a()));
    assert!(!verify(msg(), public_key_b(), signature_a()));
    assert!(!verify(msg(), public_key_a(), signature_b()));
}

#[test]
fn test_rejects_bad_lengths_and_ranges() {
    let sig = signature_a();
    assert!(!verify(msg(), public_key_a(), first_felts(sig.span(), 490)));
    assert!(!verify(msg(), public_key_a(), with_extra_zero(sig.span())));
    assert!(!verify(msg(), public_key_a(), array![]));
    assert!(!verify(msg(), first_felts(public_key_a().span(), 1), sig.clone()));
    assert!(!verify(msg(), with_extra_zero(public_key_a().span()), sig.clone()));
    assert!(!verify(msg(), public_key_a(), replace_at(sig.span(), 10, TWO_POW_128)));
    assert!(!verify(msg(), replace_at(public_key_a().span(), 1, TWO_POW_128), sig.clone()));
    // 2^128 - 1 is in range but wrong, at the first and at the last felt.
    assert!(!verify(msg(), public_key_a(), replace_at(sig.span(), 0, MAX_U128)));
    assert!(!verify(msg(), public_key_a(), replace_at(sig.span(), 490, MAX_U128)));
}

#[test]
fn test_rejects_foreign_context_signature() {
    assert!(!verify(msg(), public_key_a(), signature_foreign_context_a()));
}

#[test]
fn test_rejects_other_scheme_signature() {
    assert!(!verify(other_scheme_msg(), other_scheme_public_key(), other_scheme_signature()));
}
