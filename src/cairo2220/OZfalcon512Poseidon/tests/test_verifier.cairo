use oz_falcon512_poseidon::verifier::Falcon512PoseidonVerifier;
use crate::reference_data::{
    accept_hash_a_to_b, accept_hash_migration, acceptance_b, acceptance_migration_a, msg,
    outside_execution_hash, outside_execution_signature_b, oz_hint_signature_a, public_key_a,
    public_key_b, signature_a, signature_b,
};
use crate::utils::{Q8, Q9, TWO_POW_128, add_at, first_felts, replace_at, with_extra_zero, zeros};

fn verify(message_hash: felt252, public_key: Array<felt252>, signature: Array<felt252>) -> bool {
    Falcon512PoseidonVerifier::verify(message_hash, public_key.span(), signature.span())
}

fn is_valid_public_key(public_key: Array<felt252>) -> bool {
    Falcon512PoseidonVerifier::is_valid_public_key(public_key.span())
}

#[test]
fn test_verify_accepts_reference_signatures() {
    assert!(verify(msg(), public_key_a(), signature_a()));
    assert!(verify(msg(), public_key_b(), signature_b()));
    assert!(verify(accept_hash_a_to_b(), public_key_b(), acceptance_b()));
    assert!(verify(accept_hash_migration(), public_key_a(), acceptance_migration_a()));
    assert!(verify(outside_execution_hash(), public_key_b(), outside_execution_signature_b()));
}

#[test]
fn test_verify_rejects_other_message() {
    assert!(!verify(msg() + 1, public_key_a(), signature_a()));
}

#[test]
fn test_verify_rejects_other_key() {
    assert!(!verify(msg(), public_key_a(), signature_b()));
}

#[test]
fn test_verify_rejects_changed_felts() {
    let signature = signature_a().span();
    // Felt 0 is in s1, felt 30 in the salt, felt 32 in the hint.
    assert!(!verify(msg(), public_key_a(), add_at(signature, 0, 1)));
    assert!(!verify(msg(), public_key_a(), add_at(signature, 30, 1)));
    assert!(!verify(msg(), public_key_a(), add_at(signature, 32, 1)));
}

#[test]
fn test_verify_rejects_wrong_lengths() {
    let signature = signature_a().span();
    assert!(!verify(msg(), public_key_a(), first_felts(signature, 60)));
    // 31 felts: the length of OZ's direct layout.
    assert!(!verify(msg(), public_key_a(), first_felts(signature, 31)));
    assert!(!verify(msg(), public_key_a(), with_extra_zero(signature)));
    assert!(!verify(msg(), public_key_a(), array![]));
}

#[test]
fn test_verify_rejects_salt_length() {
    let signature = signature_a().span();
    assert!(!verify(msg(), public_key_a(), replace_at(signature, 29, 1)));
    assert!(!verify(msg(), public_key_a(), replace_at(signature, 29, 3)));
}

#[test]
fn test_verify_rejects_non_canonical() {
    let signature = signature_a().span();
    // Felt 28 of s1, then felt 28 of the hint (felt 60), with a high half that is not zero.
    assert!(!verify(msg(), public_key_a(), add_at(signature, 28, TWO_POW_128)));
    assert!(!verify(msg(), public_key_a(), add_at(signature, 60, TWO_POW_128)));
    // A low half equal to q^9, then a high half equal to q^9.
    assert!(!verify(msg(), public_key_a(), replace_at(signature, 0, Q9)));
    assert!(!verify(msg(), public_key_a(), replace_at(signature, 0, Q9 * TWO_POW_128)));
    // Felt 28 with a low half equal to q^8.
    assert!(!verify(msg(), public_key_a(), replace_at(signature, 28, Q8)));
}

#[test]
fn test_verify_rejects_oz_hint_layout() {
    assert!(!verify(msg(), public_key_a(), oz_hint_signature_a()));
}

// s1 = 0 and hint = 0 satisfy the hint relation for any key, so only the norm bound refuses
// this signature.
#[test]
fn test_verify_rejects_all_zero_signature() {
    assert!(!verify(msg(), public_key_a(), replace_at(zeros(61).span(), 29, 2)));
}

#[test]
fn test_verify_rejects_invalid_key() {
    let public_key = public_key_a().span();
    assert!(!verify(msg(), first_felts(public_key, 28), signature_a()));
    assert!(!verify(msg(), add_at(public_key, 28, TWO_POW_128), signature_a()));
}

#[test]
fn test_is_valid_public_key() {
    assert!(is_valid_public_key(public_key_a()));
    assert!(is_valid_public_key(public_key_b()));
    let public_key = public_key_a().span();
    assert!(!is_valid_public_key(first_felts(public_key, 28)));
    assert!(!is_valid_public_key(with_extra_zero(public_key)));
    assert!(!is_valid_public_key(zeros(29)));
    assert!(!is_valid_public_key(add_at(public_key, 28, TWO_POW_128)));
    assert!(!is_valid_public_key(replace_at(public_key, 0, Q9)));
}
