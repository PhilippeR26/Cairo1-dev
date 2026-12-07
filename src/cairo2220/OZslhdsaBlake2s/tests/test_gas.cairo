// Gas of one signature verification, in the release profile, on Bramble's main fixture and on its
// worst sampled signature, for Bramble's verifier and for the optimized one. The README's gas log
// records the printed values. The budgets stop any change that makes the optimized verifier cost
// more.

use core::testing::get_unspent_gas;
use oz_slh_dsa_blake2s::reference::SlhDsaBlake2sReferenceVerifier;
use oz_slh_dsa_blake2s::reference::bramble::fixtures::{message, public_key, signature};
use oz_slh_dsa_blake2s::verifier::SlhDsaBlake2sVerifier;
use crate::bramble_worst::{worst_message, worst_signature};

/// The validation limit of a transaction, in L2 gas.
const VALIDATE_MAX_SIERRA_GAS: u128 = 100000000;
/// The final budget of the optimized verifier on the main fixture: its last measured gas,
/// 21,648,346, rounded up to the next 100,000.
const MAIN_BUDGET: u128 = 21700000;
/// The final budget of the optimized verifier on the worst fixture: its last measured gas,
/// 23,561,566, rounded up to the next 100,000.
const WORST_BUDGET: u128 = 23600000;

/// Returns the gas of one call of Bramble's verifier, which must accept the signature. The data is
/// built before the measurement.
fn reference_gas(
    message_hash: felt252, public_key: Array<felt252>, signature: Array<felt252>,
) -> u128 {
    let public_key = public_key.span();
    let signature = signature.span();
    let gas_before = get_unspent_gas();
    let valid = SlhDsaBlake2sReferenceVerifier::verify(message_hash, public_key, signature);
    let gas_used = gas_before - get_unspent_gas();
    assert!(valid);
    gas_used
}

/// Returns the gas of one call of the optimized verifier, which must accept the signature. The
/// data is built before the measurement.
fn optimized_gas(
    message_hash: felt252, public_key: Array<felt252>, signature: Array<felt252>,
) -> u128 {
    let public_key = public_key.span();
    let signature = signature.span();
    let gas_before = get_unspent_gas();
    let valid = SlhDsaBlake2sVerifier::verify(message_hash, public_key, signature);
    let gas_used = gas_before - get_unspent_gas();
    assert!(valid);
    gas_used
}

#[test]
fn test_gas_main_fixture() {
    let reference = reference_gas(message(), public_key(), signature());
    println!("reference main: {reference}");
    assert!(reference < VALIDATE_MAX_SIERRA_GAS);
    let optimized = optimized_gas(message(), public_key(), signature());
    println!("optimized main: {optimized}");
    assert!(optimized < VALIDATE_MAX_SIERRA_GAS);
    assert!(optimized <= MAIN_BUDGET, "optimized main: {optimized}, budget {}", MAIN_BUDGET);
    assert!(optimized < reference, "optimized main {optimized} >= reference {reference}");
}

#[test]
fn test_gas_worst_fixture() {
    let reference = reference_gas(worst_message(), public_key(), worst_signature());
    println!("reference worst: {reference}");
    assert!(reference < VALIDATE_MAX_SIERRA_GAS);
    let optimized = optimized_gas(worst_message(), public_key(), worst_signature());
    println!("optimized worst: {optimized}");
    assert!(optimized < VALIDATE_MAX_SIERRA_GAS);
    assert!(optimized <= WORST_BUDGET, "optimized worst: {optimized}, budget {}", WORST_BUDGET);
    assert!(optimized < reference, "optimized worst {optimized} >= reference {reference}");
}
