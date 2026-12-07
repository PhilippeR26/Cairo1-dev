// The generated reference data (tests/reference_data.cairo): its shapes, its acceptance hashes,
// which follow the formula of OZ's component, and its 14 signatures, which Bramble's verifier
// accepts.

use core::hash::{HashStateExTrait, HashStateTrait};
use core::poseidon::{PoseidonTrait, poseidon_hash_span};
use oz_slh_dsa_blake2s::reference::SlhDsaBlake2sReferenceVerifier;
use starknet::ContractAddress;
use crate::reference_data::{
    accept_hash_a_to_b, accept_hash_migration, acceptance_a_over_a_to_b, acceptance_b,
    acceptance_migration_a, account_address, extra_messages, extra_public_keys, extra_signatures,
    migration_address, msg, outside_execution_hash, outside_execution_signature_b, public_key_a,
    public_key_b, signature_a, signature_b,
};

/// Asserts that every felt of `values` is below 2^128.
fn assert_all_u128(values: Span<felt252>) {
    for value in values {
        let as_u128: Option<u128> = (*value).try_into();
        assert!(as_u128.is_some());
    }
}

/// OZ's acceptance hash: Poseidon('StarkNet Message', 'accept_ownership', the account address, the
/// Poseidon hash of the current key).
fn accept_hash(address: ContractAddress, current_key: Span<felt252>) -> felt252 {
    PoseidonTrait::new()
        .update_with('StarkNet Message')
        .update_with('accept_ownership')
        .update_with(address)
        .update_with(poseidon_hash_span(current_key))
        .finalize()
}

fn verify(message_hash: felt252, public_key: Array<felt252>, signature: Array<felt252>) -> bool {
    SlhDsaBlake2sReferenceVerifier::verify(message_hash, public_key.span(), signature.span())
}

#[test]
fn test_reference_data_shapes() {
    let mut keys = array![public_key_a(), public_key_b()];
    let mut signatures = array![
        signature_a(), signature_b(), acceptance_b(), acceptance_a_over_a_to_b(),
        acceptance_migration_a(), outside_execution_signature_b(),
    ];
    assert_eq!(extra_messages().len(), 8);
    let extra_keys = extra_public_keys();
    let extra_sigs = extra_signatures();
    assert_eq!(extra_keys.len(), 8);
    assert_eq!(extra_sigs.len(), 8);
    for key in extra_keys {
        keys.append(key);
    }
    for signature in extra_sigs {
        signatures.append(signature);
    }
    for key in keys.span() {
        assert_eq!(key.len(), 2);
        assert_all_u128(key.span());
    }
    for signature in signatures.span() {
        assert_eq!(signature.len(), 491);
        assert_all_u128(signature.span());
    }
    assert_eq!(msg(), 'BENCH_MSG');
    let expected_account: ContractAddress = 'SLH_DSA_ACCOUNT'.try_into().unwrap();
    assert_eq!(account_address(), expected_account);
    let expected_migration: ContractAddress = 'SLH_DSA_MIGRATION'.try_into().unwrap();
    assert_eq!(migration_address(), expected_migration);
}

#[test]
fn test_reference_hashes_match_component_formula() {
    assert_eq!(accept_hash_a_to_b(), accept_hash(account_address(), public_key_a().span()));
    assert_eq!(accept_hash_migration(), accept_hash(migration_address(), array![].span()));
}

#[test]
fn test_reference_verifier_accepts_generated_data() {
    assert!(verify(msg(), public_key_a(), signature_a()));
    assert!(verify(msg(), public_key_b(), signature_b()));
    assert!(verify(accept_hash_a_to_b(), public_key_b(), acceptance_b()));
    assert!(verify(accept_hash_a_to_b(), public_key_a(), acceptance_a_over_a_to_b()));
    assert!(verify(accept_hash_migration(), public_key_a(), acceptance_migration_a()));
    assert!(verify(outside_execution_hash(), public_key_b(), outside_execution_signature_b()));
    let messages = extra_messages();
    let keys = extra_public_keys();
    let signatures = extra_signatures();
    for i in 0..messages.len() {
        let valid = SlhDsaBlake2sReferenceVerifier::verify(
            *messages.at(i), keys.at(i).span(), signatures.at(i).span(),
        );
        assert!(valid, "extra {}", i);
    }
}
