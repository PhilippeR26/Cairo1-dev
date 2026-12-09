// The generated reference data (tests/reference_data.cairo): its shapes, its addresses, its
// acceptance hashes, which follow the formula of OZ's component, and key B's PK.seed.

use core::hash::{HashStateExTrait, HashStateTrait};
use core::poseidon::{PoseidonTrait, poseidon_hash_span};
use starknet::ContractAddress;
use crate::reference_data::{
    accept_hash_a_to_b, accept_hash_migration, acceptance_a_over_a_to_b, acceptance_b,
    acceptance_migration_a, account_address, extra_messages, extra_public_keys, extra_signatures,
    migration_address, msg, other_scheme_public_key, other_scheme_signature,
    outside_execution_signature_b, public_key_a, public_key_b, signature_a, signature_b,
    signature_foreign_context_a, signature_max_a, signature_randomized_a, signature_zero_a,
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

#[test]
fn test_reference_data_shapes() {
    let mut keys = array![public_key_a(), public_key_b(), other_scheme_public_key()];
    let mut signatures = array![
        signature_a(), signature_b(), acceptance_b(), acceptance_a_over_a_to_b(),
        acceptance_migration_a(), outside_execution_signature_b(), signature_zero_a(),
        signature_max_a(), signature_randomized_a(), signature_foreign_context_a(),
        other_scheme_signature(),
    ];
    assert_eq!(extra_messages().len(), 16);
    let extra_keys = extra_public_keys();
    let extra_sigs = extra_signatures();
    assert_eq!(extra_keys.len(), 16);
    assert_eq!(extra_sigs.len(), 16);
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
    let expected_account: ContractAddress = 'SLH_ACCOUNT'.try_into().unwrap();
    assert_eq!(account_address(), expected_account);
    let expected_migration: ContractAddress = 'SLH_MIGRATION'.try_into().unwrap();
    assert_eq!(migration_address(), expected_migration);
}

#[test]
fn test_reference_hashes_match_component_formula() {
    assert_eq!(accept_hash_a_to_b(), accept_hash(account_address(), public_key_a().span()));
    assert_eq!(accept_hash_migration(), accept_hash(migration_address(), array![].span()));
}

#[test]
fn test_key_b_seed_has_its_top_bit_set() {
    let seed: u256 = (*public_key_b().at(0)).into();
    assert!(seed.low >= 0x80000000000000000000000000000000);
}
