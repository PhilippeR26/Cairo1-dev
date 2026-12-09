// The account class: deployment, signatures, and validation gas. Adapted from the OZslhdsaBlake2s
// package (tests/test_account.cairo). The gas is measured as in OZ's tests of its Falcon presets
// (packages/presets/src/tests/test_falcon_512_accounts.cairo at v4.1.0-rc.0).
use core::testing::get_unspent_gas;
use openzeppelin_interfaces::accounts::{FeltArrayAccountABIDispatcherTrait, ISRC6_ID};
use openzeppelin_interfaces::introspection::{ISRC5Dispatcher, ISRC5DispatcherTrait, ISRC5_ID};
use openzeppelin_interfaces::src9::ISRC9_V2_ID;
use snforge_std::{start_cheat_signature_global, start_cheat_transaction_hash_global};
use crate::reference_data::{
    msg, public_key_a, signature_a, signature_b, signature_foreign_context_a,
};
use crate::utils::{
    MAX_U128, TWO_POW_128, account_class, add_at, deploy, first_felts, replace_at, try_deploy,
    with_extra_zero,
};

// Starknet's cap on validation gas (validate_max_sierra_gas), as in OZ's tests.
const VALIDATE_MAX_SIERRA_GAS: u128 = 100000000;
// OZ's budget: 80% of the cap.
const VALIDATION_GAS_BUDGET: u128 = VALIDATE_MAX_SIERRA_GAS * 80 / 100;

const INVOKE: u32 = 0;
const DECLARE: u32 = 1;
const DEPLOY: u32 = 2;

fn assert_constructor_rejects_key(public_key: Array<felt252>) {
    match try_deploy(account_class(), public_key) {
        Result::Ok(_) => panic!("Deployment with an invalid key should fail"),
        Result::Err(panic_data) => assert_eq!(*panic_data.at(0), 'SLH-DSA: invalid public key'),
    }
}

fn assert_constructor_accepts_key(public_key: Array<felt252>) {
    let account = deploy(account_class(), public_key.clone());
    assert_eq!(account.get_public_key().span(), public_key.span());
}

/// Deploys the class `name` with `public_key`, then runs one validation entry point on the
/// transaction hash `message_hash` and `signature`. It must return VALIDATED within OZ's budget.
/// Prints and returns the gas, which includes the dispatcher overhead and excludes the deployment.
fn assert_validation_gas(
    name: ByteArray,
    public_key: Array<felt252>,
    message_hash: felt252,
    signature: Array<felt252>,
    entrypoint: u32,
) -> u128 {
    let account = deploy(name.clone(), public_key.clone());
    start_cheat_transaction_hash_global(message_hash);
    start_cheat_signature_global(signature.span());
    let gas_before = get_unspent_gas();
    let result = match entrypoint {
        0 => account.__validate__(array![]),
        1 => account.__validate_declare__(0),
        2 => account.__validate_deploy__(0, 0, public_key),
        _ => panic!("Unknown validation entrypoint"),
    };
    let gas_used = gas_before - get_unspent_gas();
    let label: ByteArray = match entrypoint {
        0 => "validate",
        1 => "validate_declare",
        _ => "validate_deploy",
    };
    println!("{name} {label}: {gas_used}");
    assert_eq!(result, starknet::VALIDATED);
    assert!(gas_used <= VALIDATION_GAS_BUDGET, "Validation gas: {gas_used}");
    gas_used
}

fn validate(message_hash: felt252, signature: Array<felt252>) {
    let account = deploy(account_class(), public_key_a());
    start_cheat_transaction_hash_global(message_hash);
    start_cheat_signature_global(signature.span());
    account.__validate__(array![]);
}

#[test]
fn test_constructor_sets_key_and_interfaces() {
    let account = deploy(account_class(), public_key_a());
    assert_eq!(account.get_public_key().span(), public_key_a().span());
    assert_eq!(account.getPublicKey().span(), public_key_a().span());
    let src5 = ISRC5Dispatcher { contract_address: account.contract_address };
    assert!(src5.supports_interface(ISRC5_ID));
    assert!(src5.supports_interface(ISRC6_ID));
    assert!(src5.supports_interface(ISRC9_V2_ID));
}

#[test]
fn test_constructor_checks_keys() {
    assert_constructor_rejects_key(array![0, 0]);
    assert_constructor_rejects_key(array![1]);
    assert_constructor_rejects_key(array![1, 2, 3]);
    assert_constructor_rejects_key(array![TWO_POW_128, 1]);
    // The largest values, and a zero in one felt only, are valid keys.
    assert_constructor_accepts_key(array![MAX_U128, MAX_U128]);
    assert_constructor_accepts_key(array![0, 1]);
    assert_constructor_accepts_key(array![1, 0]);
}

#[test]
fn test_is_valid_signature_accepts_reference() {
    let account = deploy(account_class(), public_key_a());
    assert_eq!(account.is_valid_signature(msg(), signature_a()), starknet::VALIDATED);
    assert_eq!(account.isValidSignature(msg(), signature_a()), starknet::VALIDATED);
}

// A bad signature gives 0. It does not make the account panic.
#[test]
fn test_is_valid_signature_returns_zero() {
    let account = deploy(account_class(), public_key_a());
    assert_eq!(account.is_valid_signature(msg() + 1, signature_a()), 0);
    let sig = signature_a();
    let mut bad_signatures = array![signature_b(), signature_foreign_context_a()];
    // One felt changed: in R, in a FORS secret, a FORS node, a WOTS value, an XMSS node, the last.
    for i in array![0_u32, 1, 2, 183, 350, 490].span() {
        bad_signatures.append(add_at(sig.span(), *i, 1));
    }
    bad_signatures.append(first_felts(sig.span(), 490));
    bad_signatures.append(with_extra_zero(sig.span()));
    bad_signatures.append(replace_at(sig.span(), 10, TWO_POW_128));
    bad_signatures.append(array![]);
    let mut index: u32 = 0;
    for bad_signature in bad_signatures {
        let result = account.is_valid_signature(msg(), bad_signature);
        assert!(result == 0, "Bad signature {index} not rejected");
        index += 1;
    }
}

// A key with one zero half passes the key rule; no signature of key A is valid under it.
#[test]
fn test_is_valid_signature_half_zero_key_returns_zero() {
    let account = deploy(account_class(), array![0, 1]);
    assert_eq!(account.is_valid_signature(msg(), signature_a()), 0);
}

#[test]
fn test_validation_gas_invoke() {
    assert_validation_gas(account_class(), public_key_a(), msg(), signature_a(), INVOKE);
}

#[test]
fn test_validation_gas_declare() {
    assert_validation_gas(account_class(), public_key_a(), msg(), signature_a(), DECLARE);
}

#[test]
fn test_validation_gas_deploy() {
    assert_validation_gas(account_class(), public_key_a(), msg(), signature_a(), DEPLOY);
}

// A signature that does not match the transaction makes validation panic (it does not return
// 0), so the transaction is rejected.
#[test]
#[should_panic(expected: 'SLH-DSA: invalid signature')]
fn test_validate_rejects_wrong_hash() {
    validate(msg() + 1, signature_a());
}

#[test]
#[should_panic(expected: 'SLH-DSA: invalid signature')]
fn test_validate_rejects_other_key() {
    validate(msg(), signature_b());
}

#[test]
#[should_panic(expected: 'SLH-DSA: invalid signature')]
fn test_validate_rejects_out_of_range_felt() {
    validate(msg(), replace_at(signature_a().span(), 10, TWO_POW_128));
}

#[test]
#[should_panic(expected: 'SLH-DSA: invalid signature')]
fn test_validate_rejects_foreign_context_signature() {
    validate(msg(), signature_foreign_context_a());
}
