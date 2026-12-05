// The account class: deployment, signatures, and validation gas. The gas is measured as in OZ's
// tests of its Falcon presets (packages/presets/src/tests/test_falcon_512_accounts.cairo at
// v4.1.0-rc.0).
use core::testing::get_unspent_gas;
use openzeppelin_interfaces::accounts::{FeltArrayAccountABIDispatcherTrait, ISRC6_ID};
use openzeppelin_interfaces::introspection::{ISRC5Dispatcher, ISRC5DispatcherTrait, ISRC5_ID};
use openzeppelin_interfaces::src9::ISRC9_V2_ID;
use snforge_std::{start_cheat_signature_global, start_cheat_transaction_hash_global};
use crate::reference_data::{msg, oz_hint_signature_a, public_key_a, signature_a, signature_b};
use crate::utils::{
    Q8, Q9, TWO_POW_128, add_at, deploy, first_felts, oz_hint_class, poseidon_class, replace_at,
    try_deploy, try_deploy_raw, with_extra_zero, zeros,
};

// Starknet's cap on validation gas (validate_max_sierra_gas), as in OZ's tests.
const VALIDATE_MAX_SIERRA_GAS: u128 = 100000000;
// OZ's budget: 80% of the cap.
const VALIDATION_GAS_BUDGET: u128 = VALIDATE_MAX_SIERRA_GAS * 80 / 100;

const INVOKE: u32 = 0;
const DECLARE: u32 = 1;
const DEPLOY: u32 = 2;

/// Every signature that `test_verifier.cairo` rejects for msg() and key A.
fn bad_signatures() -> Array<Array<felt252>> {
    let signature = signature_a().span();
    array![
        // Key B signed it.
        signature_b(),
        // One felt changed: in s1, in the salt, in the hint.
        add_at(signature, 0, 1),
        add_at(signature, 30, 1),
        add_at(signature, 32, 1),
        // Wrong lengths: 60, 31 (OZ's direct layout), 62 and 0 felts.
        first_felts(signature, 60),
        first_felts(signature, 31),
        with_extra_zero(signature),
        array![],
        // A salt length other than 2.
        replace_at(signature, 29, 1),
        replace_at(signature, 29, 3),
        // Encodings that are not canonical.
        add_at(signature, 28, TWO_POW_128),
        add_at(signature, 60, TWO_POW_128),
        replace_at(signature, 0, Q9),
        replace_at(signature, 0, Q9 * TWO_POW_128),
        replace_at(signature, 28, Q8),
        // OZ's hint layout: 60 felts, SHAKE-256 hash-to-point.
        oz_hint_signature_a(),
        // All zero, with the salt length 2: only the norm bound refuses it.
        replace_at(zeros(61).span(), 29, 2),
    ]
}

fn assert_constructor_rejects_key(public_key: Array<felt252>) {
    match try_deploy(poseidon_class(), public_key) {
        Result::Ok(_) => panic!("Deployment with an invalid key should fail"),
        Result::Err(panic_data) => assert_eq!(*panic_data.at(0), 'Falcon512: invalid public key'),
    }
}

fn assert_validation_gas(name: ByteArray, signature: Array<felt252>, entrypoint: u32) {
    let account = deploy(name.clone(), public_key_a());
    start_cheat_transaction_hash_global(msg());
    start_cheat_signature_global(signature.span());
    let gas_before = get_unspent_gas();
    let result = match entrypoint {
        0 => account.__validate__(array![]),
        1 => account.__validate_declare__(0),
        2 => account.__validate_deploy__(0, 0, public_key_a()),
        _ => panic!("Unknown validation entrypoint"),
    };
    // Includes the dispatcher overhead, excludes the deployment.
    let gas_used = gas_before - get_unspent_gas();
    println!("{name} entrypoint {entrypoint}: {gas_used}");
    assert_eq!(result, starknet::VALIDATED);
    assert!(gas_used <= VALIDATION_GAS_BUDGET, "Validation gas: {gas_used}");
}

fn validate(message_hash: felt252, signature: Array<felt252>) {
    let account = deploy(poseidon_class(), public_key_a());
    start_cheat_transaction_hash_global(message_hash);
    start_cheat_signature_global(signature.span());
    account.__validate__(array![]);
}

#[test]
fn test_constructor_sets_key_and_interfaces() {
    let account = deploy(poseidon_class(), public_key_a());
    assert_eq!(account.get_public_key().span(), public_key_a().span());
    assert_eq!(account.getPublicKey().span(), public_key_a().span());

    let src5 = ISRC5Dispatcher { contract_address: account.contract_address };
    assert!(src5.supports_interface(ISRC5_ID));
    assert!(src5.supports_interface(ISRC6_ID));
    assert!(src5.supports_interface(ISRC9_V2_ID));
}

#[test]
fn test_constructor_rejects_invalid_keys() {
    let public_key = public_key_a().span();
    assert_constructor_rejects_key(zeros(29));
    assert_constructor_rejects_key(first_felts(public_key, 28));
    assert_constructor_rejects_key(add_at(public_key, 28, TWO_POW_128));
    assert_constructor_rejects_key(replace_at(public_key, 0, Q9));
}

// S2morrow's constructor takes the 29 felts without their length. This constructor reads an
// array, so it takes the first felt as the length, and the deployment fails.
#[test]
fn test_deploy_rejects_s2morrow_calldata() {
    assert!(try_deploy_raw(poseidon_class(), public_key_a()).is_err());
}

#[test]
fn test_is_valid_signature_accepts_reference() {
    let account = deploy(poseidon_class(), public_key_a());
    assert_eq!(account.is_valid_signature(msg(), signature_a()), starknet::VALIDATED);
    assert_eq!(account.isValidSignature(msg(), signature_a()), starknet::VALIDATED);
}

// A bad signature gives 0. It does not make the account panic.
#[test]
fn test_is_valid_signature_returns_zero() {
    let account = deploy(poseidon_class(), public_key_a());
    assert_eq!(account.is_valid_signature(msg() + 1, signature_a()), 0);
    let mut index: u32 = 0;
    for signature in bad_signatures() {
        let result = account.is_valid_signature(msg(), signature);
        assert!(result == 0, "Bad signature {index} not rejected");
        index += 1;
    }
}

#[test]
#[available_gas(l2_gas: 110000000)]
fn test_validation_gas_invoke() {
    assert_validation_gas(poseidon_class(), signature_a(), INVOKE);
}

#[test]
#[available_gas(l2_gas: 110000000)]
fn test_validation_gas_declare() {
    assert_validation_gas(poseidon_class(), signature_a(), DECLARE);
}

#[test]
#[available_gas(l2_gas: 110000000)]
fn test_validation_gas_deploy() {
    assert_validation_gas(poseidon_class(), signature_a(), DEPLOY);
}

// OZ's hint preset, with the same key and message: its cost is printed in the same run.
#[test]
#[available_gas(l2_gas: 110000000)]
fn test_oz_hint_validation_gas_invoke() {
    assert_validation_gas(oz_hint_class(), oz_hint_signature_a(), INVOKE);
}

// A signature that does not match the transaction makes validation panic (it does not return
// 0), so the transaction is rejected.
#[test]
#[should_panic(expected: 'Falcon512: invalid signature')]
fn test_validate_rejects_wrong_hash() {
    validate(msg() + 1, signature_a());
}

#[test]
#[should_panic(expected: 'Falcon512: invalid signature')]
fn test_validate_rejects_other_key() {
    validate(msg(), signature_b());
}
