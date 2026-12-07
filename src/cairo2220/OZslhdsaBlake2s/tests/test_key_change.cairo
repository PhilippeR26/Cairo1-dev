// Key change, class upgrades, migration from OZ's Stark account, and SNIP-9 outside execution.
// Adapted from the OZfalcon512Poseidon package (tests/test_key_change.cairo). These tests pin what
// the component does with this verifier. The acceptance and SNIP-9 signatures are bound to an
// address: account_address() or migration_address().
use core::poseidon::poseidon_hash_span;
use openzeppelin_interfaces::accounts::{
    FeltArrayAccountABIDispatcher, FeltArrayAccountABIDispatcherTrait, ISRC6Dispatcher,
    ISRC6DispatcherTrait,
};
use openzeppelin_interfaces::src9::{ISRC9_V2Dispatcher, ISRC9_V2DispatcherTrait, OutsideExecution};
use openzeppelin_interfaces::upgrades::{IUpgradeableDispatcher, IUpgradeableDispatcherTrait};
use oz_slh_dsa_blake2s::account_component::SlhDsaAccountComponent::{
    Event, OwnerAdded, OwnerRemoved,
};
use snforge_std::{
    CheatSpan, EventSpyAssertionsTrait, cheat_caller_address, get_class_hash, spy_events,
    start_cheat_block_timestamp_global, start_cheat_caller_address, start_cheat_chain_id_global,
    start_cheat_transaction_version,
};
use starknet::ContractAddress;
use starknet::account::Call;
use crate::reference_data::{
    acceptance_a_over_a_to_b, acceptance_b, acceptance_migration_a, account_address,
    migration_address, msg, outside_execution_signature_b, public_key_a, public_key_b, signature_a,
    signature_b,
};
use crate::utils::{
    account_class, class_hash, deploy, deploy_at, deploy_raw_at, reference_class, stark_class,
};

// ---------- Key change ----------

/// Deploys this class with key A at account_address(), then calls set_public_key from the
/// account itself.
fn set_key_from_self(new_public_key: Array<felt252>, acceptance: Array<felt252>) {
    let address = account_address();
    let account = deploy_at(account_class(), address, public_key_a());
    start_cheat_caller_address(address, address);
    account.set_public_key(new_public_key, acceptance.span());
}

#[test]
fn test_set_public_key_rotates() {
    let address = account_address();
    let account = deploy_at(account_class(), address, public_key_a());
    start_cheat_caller_address(address, address);
    let mut spy = spy_events();
    account.set_public_key(public_key_b(), acceptance_b().span());

    assert_eq!(account.get_public_key().span(), public_key_b().span());
    let removed_owner_guid = poseidon_hash_span(public_key_a().span());
    let new_owner_guid = poseidon_hash_span(public_key_b().span());
    spy
        .assert_emitted(
            @array![
                (address, Event::OwnerRemoved(OwnerRemoved { removed_owner_guid })),
                (address, Event::OwnerAdded(OwnerAdded { new_owner_guid })),
            ],
        );
    // The old key no longer signs for the account. The new key does.
    assert_eq!(account.is_valid_signature(msg(), signature_a()), 0);
    assert_eq!(account.is_valid_signature(msg(), signature_b()), starknet::VALIDATED);
}

#[test]
#[should_panic(expected: 'SLH-DSA: unauthorized')]
fn test_set_public_key_rejects_other_caller() {
    let account = deploy_at(account_class(), account_address(), public_key_a());
    account.set_public_key(public_key_b(), acceptance_b().span());
}

// The acceptance must sign the acceptance hash: here key B signed msg() instead.
#[test]
#[should_panic(expected: 'SLH-DSA: invalid signature')]
fn test_set_public_key_rejects_wrong_message() {
    set_key_from_self(public_key_b(), signature_b());
}

// The acceptance must come from the new key: here key A signed the right hash.
#[test]
#[should_panic(expected: 'SLH-DSA: invalid signature')]
fn test_set_public_key_rejects_other_key() {
    set_key_from_self(public_key_b(), acceptance_a_over_a_to_b());
}

// The acceptance hash holds the account address: B's acceptance for account_address() does not
// work at migration_address(), even with the same current key A.
#[test]
#[should_panic(expected: 'SLH-DSA: invalid signature')]
fn test_set_public_key_rejects_acceptance_for_other_address() {
    let address = migration_address();
    let account = deploy_at(account_class(), address, public_key_a());
    start_cheat_caller_address(address, address);
    account.set_public_key(public_key_b(), acceptance_b().span());
}

#[test]
#[should_panic(expected: 'SLH-DSA: invalid public key')]
fn test_set_public_key_rejects_invalid_key() {
    set_key_from_self(array![0, 0], acceptance_b());
}

// ---------- Upgrade ----------

/// Deploys `source` with key A, then upgrades it to `target` from the account itself.
fn upgrade_from_self(source: ByteArray, target: ByteArray) -> FeltArrayAccountABIDispatcher {
    let account = deploy(source, public_key_a());
    let address = account.contract_address;
    start_cheat_caller_address(address, address);
    IUpgradeableDispatcher { contract_address: address }.upgrade(class_hash(target));
    account
}

#[test]
#[should_panic(expected: 'SLH-DSA: unauthorized')]
fn test_upgrade_rejects_other_caller() {
    let account = deploy(account_class(), public_key_a());
    IUpgradeableDispatcher { contract_address: account.contract_address }
        .upgrade(class_hash(reference_class()));
}

#[test]
#[should_panic(expected: 'Class hash cannot be zero')]
fn test_upgrade_rejects_zero_class_hash() {
    let account = deploy(account_class(), public_key_a());
    let address = account.contract_address;
    start_cheat_caller_address(address, address);
    IUpgradeableDispatcher { contract_address: address }.upgrade(0.try_into().unwrap());
}

// An upgrade keeps the address and the key. Both classes accept the same signatures.
#[test]
fn test_upgrade_to_reference_and_back_keeps_key() {
    let account = upgrade_from_self(account_class(), reference_class());
    let address = account.contract_address;
    assert_eq!(get_class_hash(address), class_hash(reference_class()));
    assert_eq!(account.get_public_key().span(), public_key_a().span());
    assert_eq!(account.is_valid_signature(msg(), signature_a()), starknet::VALIDATED);

    // The caller is still the account itself.
    IUpgradeableDispatcher { contract_address: address }.upgrade(class_hash(account_class()));
    assert_eq!(get_class_hash(address), class_hash(account_class()));
    assert_eq!(account.get_public_key().span(), public_key_a().span());
    assert_eq!(account.is_valid_signature(msg(), signature_a()), starknet::VALIDATED);
}

// ---------- Migration from OZ's Stark account ----------

// As in OZ's presets/src/tests/test_falcon_512_migration.cairo: one transaction runs `upgrade` to
// this class, then `set_public_key` with key A. The account has no SLH-DSA key yet, so A's
// acceptance is over the empty key.
#[test]
fn test_migration_from_stark_account() {
    let address = migration_address();
    deploy_raw_at(stark_class(), address, array!['STARK_KEY']);
    let target = class_hash(account_class());

    let mut set_key_calldata = array![];
    public_key_a().serialize(ref set_key_calldata);
    acceptance_migration_a().serialize(ref set_key_calldata);
    let calls = array![
        Call {
            to: address, selector: selector!("upgrade"), calldata: array![target.into()].span(),
        },
        Call {
            to: address, selector: selector!("set_public_key"), calldata: set_key_calldata.span(),
        },
    ];

    start_cheat_transaction_version(address, 1);
    // Only the outer call comes from the protocol (caller 0). The two self-calls keep their real
    // caller, the account, so their `assert_only_self` passes.
    let zero: ContractAddress = 0.try_into().unwrap();
    cheat_caller_address(address, zero, CheatSpan::TargetCalls(1));
    ISRC6Dispatcher { contract_address: address }.__execute__(calls);

    assert_eq!(get_class_hash(address), target);
    let account = FeltArrayAccountABIDispatcher { contract_address: address };
    assert_eq!(account.get_public_key().span(), public_key_a().span());
    assert_eq!(account.is_valid_signature(msg(), signature_a()), starknet::VALIDATED);
}

// An upgrade without set_public_key leaves no SLH-DSA key, so the account accepts no signature.
#[test]
fn test_upgrade_alone_leaves_empty_key() {
    let address = migration_address();
    deploy_raw_at(stark_class(), address, array!['STARK_KEY']);
    start_cheat_caller_address(address, address);
    IUpgradeableDispatcher { contract_address: address }.upgrade(class_hash(account_class()));

    let account = FeltArrayAccountABIDispatcher { contract_address: address };
    assert_eq!(account.get_public_key().len(), 0);
    assert_eq!(account.is_valid_signature(msg(), signature_a()), 0);
}

// ---------- SNIP-9 outside execution V2 ----------

// The message of outside_execution_signature_b(): caller ANY_CALLER, nonce 5, execute_after 10,
// execute_before 20, no calls, chain id SN_SEPOLIA, account account_address().
fn outside_execution() -> OutsideExecution {
    OutsideExecution {
        caller: 'ANY_CALLER'.try_into().unwrap(),
        nonce: 5,
        execute_after: 10,
        execute_before: 20,
        calls: array![].span(),
    }
}

/// Deploys this class with key B at account_address(), on SN_SEPOLIA at timestamp 15.
fn setup_src9() -> ISRC9_V2Dispatcher {
    let account = deploy_at(account_class(), account_address(), public_key_b());
    start_cheat_chain_id_global('SN_SEPOLIA');
    start_cheat_block_timestamp_global(15);
    ISRC9_V2Dispatcher { contract_address: account.contract_address }
}

#[test]
fn test_src9_executes_from_outside() {
    let src9 = setup_src9();
    assert!(src9.is_valid_outside_execution_nonce(5));
    src9.execute_from_outside_v2(outside_execution(), outside_execution_signature_b().span());
    assert!(!src9.is_valid_outside_execution_nonce(5));
}

#[test]
#[should_panic(expected: 'SRC9: duplicated nonce')]
fn test_src9_rejects_replay() {
    let src9 = setup_src9();
    let signature = outside_execution_signature_b();
    src9.execute_from_outside_v2(outside_execution(), signature.span());
    src9.execute_from_outside_v2(outside_execution(), signature.span());
}

#[test]
#[should_panic(expected: 'SRC9: invalid signature')]
fn test_src9_rejects_empty_signature() {
    let src9 = setup_src9();
    src9.execute_from_outside_v2(outside_execution(), array![].span());
}
