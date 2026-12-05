use core::hash::{HashStateExTrait, HashStateTrait};
use core::poseidon::{PoseidonTrait, poseidon_hash_span};
use starknet::ContractAddress;
use crate::reference_data::{
    accept_hash_a_to_b, accept_hash_migration, acceptance_b, acceptance_migration_a,
    account_address, migration_address, msg, outside_execution_hash, outside_execution_signature_b,
    oz_hint_signature_a, public_key_a, public_key_b, signature_a, signature_b,
};

#[test]
fn test_reference_data_shapes() {
    assert_eq!(public_key_a().len(), 29);
    assert_eq!(public_key_b().len(), 29);
    let signatures = array![
        signature_a(), signature_b(), acceptance_b(), acceptance_migration_a(),
        outside_execution_signature_b(),
    ];
    for signature in signatures {
        assert_eq!(signature.len(), 61);
        assert_eq!(*signature.at(29), 2);
    }
    assert_eq!(oz_hint_signature_a().len(), 60);
    assert_eq!(msg(), 'BENCH_MSG');
    let expected_account: ContractAddress = 'FALCON_ACCOUNT'.try_into().unwrap();
    assert_eq!(account_address(), expected_account);
    let expected_migration: ContractAddress = 'FALCON_MIGRATION'.try_into().unwrap();
    assert_eq!(migration_address(), expected_migration);
}

// The hashes made by starknet.js equal OZ's: the formula of OZ's assert_valid_new_owner, and
// two fixed values of OZ's test data (spec, phase 2).
#[test]
fn test_reference_hashes_match_oz() {
    let expected = PoseidonTrait::new()
        .update_with('StarkNet Message')
        .update_with('accept_ownership')
        .update_with(account_address())
        .update_with(poseidon_hash_span(public_key_a().span()))
        .finalize();
    assert_eq!(accept_hash_a_to_b(), expected);
    assert_eq!(
        accept_hash_migration(), 0x4cd1d8e37687d438b941364f25ae8c1d3198903239a23dd49add4f3c250a61b,
    );
    assert_eq!(
        outside_execution_hash(), 0x6b92f58cb9070d5700b3dfbc62e82131a570bc1d2ca9133db3842f94eceeac4,
    );
}
