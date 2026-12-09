// The gas of the verifier alone, on the reference signatures: it prints each value, the min and
// the max, and fails if the max goes over MAX_BUDGET.
use core::testing::get_unspent_gas;
use oz_slh_blake2s_128s::verifier::SlhBlake2s128sVerifier;
use crate::reference_data::{
    extra_messages, extra_public_keys, extra_signatures, msg, public_key_a, public_key_b,
    signature_a, signature_b,
};

const VALIDATE_MAX_SIERRA_GAS: u128 = 100000000;
/// The largest gas measured on the reference signatures (23,741,372), rounded up to the next
/// 100,000.
const MAX_BUDGET: u128 = 23800000;

/// The gas of one call of the verifier, which must accept the signature. The data is built before.
fn verify_gas(message_hash: felt252, public_key: Span<felt252>, signature: Span<felt252>) -> u128 {
    let gas_before = get_unspent_gas();
    let valid = SlhBlake2s128sVerifier::verify(message_hash, public_key, signature);
    let gas_used = gas_before - get_unspent_gas();
    assert!(valid);
    gas_used
}

#[test]
fn test_gas_reference_signatures() {
    let mut gases = array![
        verify_gas(msg(), public_key_a().span(), signature_a().span()),
        verify_gas(msg(), public_key_b().span(), signature_b().span()),
    ];
    let messages = extra_messages();
    let keys = extra_public_keys();
    let signatures = extra_signatures();
    for i in 0..messages.len() {
        gases.append(verify_gas(*messages.at(i), keys.at(i).span(), signatures.at(i).span()));
    }
    let mut min = VALIDATE_MAX_SIERRA_GAS;
    let mut max = 0;
    for gas in gases.span() {
        println!("verify: {}", *gas);
        if *gas < min {
            min = *gas;
        }
        if *gas > max {
            max = *gas;
        }
    }
    println!("verify min: {min}, max: {max}");
    assert!(max < VALIDATE_MAX_SIERRA_GAS);
    assert!(max <= MAX_BUDGET, "max {max}, budget {}", MAX_BUDGET);
}
