// The optimized verifier against Bramble's verifier, copied unchanged. Every test compares the two:
// the same verdict on valid, tampered and malformed data, and the same FORS public key and
// hypertree root on any data, valid or not. The roots catch a change that the verdict alone would
// hide: a random signature is refused by both verifiers, but a wrong step changes the root it
// gives.

use core::poseidon::poseidon_hash_span;
use oz_slh_dsa_blake2s::reference::SlhDsaBlake2sReferenceVerifier;
use oz_slh_dsa_blake2s::reference::bramble::fixtures::{
    message, message_2, public_key, public_key_2, signature, signature_2,
};
use oz_slh_dsa_blake2s::reference::bramble::root_probe::reference_fors_pk_and_root;
use oz_slh_dsa_blake2s::verifier::{SlhDsaBlake2sVerifier, fors_pk_and_root};
use crate::bramble_worst::{worst_message, worst_signature};
use crate::reference_data::{
    accept_hash_a_to_b, accept_hash_migration, acceptance_a_over_a_to_b, acceptance_b,
    acceptance_migration_a, extra_messages, extra_public_keys, extra_signatures, msg,
    outside_execution_hash, outside_execution_signature_b, public_key_a, public_key_b, signature_a,
    signature_b,
};
use crate::utils::{
    MAX_U128, TWO_POW_128, add_at, first_felts, pseudo_random_felts, replace_at, swap_at,
    with_extra_zero, zeros,
};

/// Asserts that both verifiers give the same verdict. Returns it.
fn same(message_hash: felt252, public_key: Array<felt252>, signature: Array<felt252>) -> bool {
    let optimized = SlhDsaBlake2sVerifier::verify(
        message_hash, public_key.span(), signature.span(),
    );
    let reference = SlhDsaBlake2sReferenceVerifier::verify(
        message_hash, public_key.span(), signature.span(),
    );
    assert_eq!(optimized, reference);
    optimized
}

/// Asserts that both verifiers give the same FORS public key and hypertree root. Returns them.
fn same_root(
    message_hash: felt252, public_key: Array<felt252>, signature: Array<felt252>,
) -> Option<(u128, u128)> {
    let optimized = fors_pk_and_root(message_hash, public_key.span(), signature.span());
    let reference = reference_fors_pk_and_root(message_hash, public_key.span(), signature.span());
    assert_eq!(optimized, reference);
    optimized
}

/// Bramble's main, second and worst fixtures: (message, key, signature).
fn bramble_data() -> Array<(felt252, Array<felt252>, Array<felt252>)> {
    array![
        (message(), public_key(), signature()), (message_2(), public_key_2(), signature_2()),
        (worst_message(), public_key(), worst_signature()),
    ]
}

/// The 14 valid triples of the generated data: (message, key, signature).
fn generated_data() -> Array<(felt252, Array<felt252>, Array<felt252>)> {
    let mut data = array![
        (msg(), public_key_a(), signature_a()), (msg(), public_key_b(), signature_b()),
        (accept_hash_a_to_b(), public_key_b(), acceptance_b()),
        (accept_hash_a_to_b(), public_key_a(), acceptance_a_over_a_to_b()),
        (accept_hash_migration(), public_key_a(), acceptance_migration_a()),
        (outside_execution_hash(), public_key_b(), outside_execution_signature_b()),
    ];
    let mut keys = extra_public_keys();
    let mut signatures = extra_signatures();
    for message_hash in extra_messages() {
        data.append((message_hash, keys.pop_front().unwrap(), signatures.pop_front().unwrap()));
    }
    data
}

/// Asserts that both verifiers accept every triple of `data`.
fn assert_same_and_valid(data: Array<(felt252, Array<felt252>, Array<felt252>)>) {
    let mut i: u32 = 0;
    for item in data {
        let (message_hash, public_key, signature) = item;
        assert!(same(message_hash, public_key, signature), "triple {}", i);
        i += 1;
    }
}

/// Asserts that the probe gives, for every triple of `data`, a root equal to the second key felt.
fn assert_probe_root_is_key(data: Array<(felt252, Array<felt252>, Array<felt252>)>) {
    let mut i: u32 = 0;
    for item in data {
        let (message_hash, public_key, signature) = item;
        match reference_fors_pk_and_root(message_hash, public_key.span(), signature.span()) {
            Option::Some((_, root)) => {
                let root: felt252 = root.into();
                assert_eq!(root, *public_key.at(1), "triple {}", i);
            },
            Option::None => panic!("the probe refused triple {}", i),
        }
        i += 1;
    }
}

/// Asserts that both verifiers give a root for random data: seeds `first` to `first + 7`.
fn assert_same_root_on_random_data(first: felt252) {
    for offset in 0..8_u32 {
        let seed = first + offset.into();
        let message_hash = poseidon_hash_span(array![seed].span());
        let public_key = pseudo_random_felts(1000 + seed, 2);
        let signature = pseudo_random_felts(2000 + seed, 491);
        assert!(same_root(message_hash, public_key, signature).is_some(), "seed {}", seed);
    }
}

#[test]
fn test_same_verdict_on_bramble_fixtures() {
    assert_same_and_valid(bramble_data());
}

#[test]
fn test_same_verdict_on_generated_data() {
    assert_same_and_valid(generated_data());
}

#[test]
fn test_same_verdict_on_tampered_data() {
    let sig = signature_a();
    for i in array![0_u32, 1, 2, 104, 170, 183, 217, 350, 447, 490].span() {
        assert!(!same(msg(), public_key_a(), add_at(sig.span(), *i, 1)), "position {}", *i);
    }
    assert!(!same(msg(), public_key_a(), swap_at(sig.span(), 5, 6)));
    assert!(!same(msg() + 1, public_key_a(), signature_a()));
    let key = public_key_a();
    assert!(!same(msg(), add_at(key.span(), 0, 1), signature_a()));
    assert!(!same(msg(), add_at(key.span(), 1, 1), signature_a()));
    assert!(!same(msg(), public_key_b(), signature_a()));
}

#[test]
fn test_same_verdict_on_malformed_data() {
    let sig = signature_a();
    let key = public_key_a();
    let mut cases: Array<(Array<felt252>, Array<felt252>)> = array![
        (key.clone(), array![]), (key.clone(), first_felts(sig.span(), 1)),
        (key.clone(), first_felts(sig.span(), 490)), (key.clone(), with_extra_zero(sig.span())),
        (key.clone(), zeros(1000)),
    ];
    for i in array![0_u32, 10, 183, 490].span() {
        cases.append((key.clone(), replace_at(sig.span(), *i, TWO_POW_128)));
        cases.append((key.clone(), replace_at(sig.span(), *i, -1)));
    }
    cases.append((first_felts(key.span(), 1), sig.clone()));
    cases.append((with_extra_zero(key.span()), sig.clone()));
    cases.append((replace_at(key.span(), 0, TWO_POW_128), sig.clone()));
    cases.append((replace_at(key.span(), 1, -1), sig.clone()));
    let mut i: u32 = 0;
    for case in cases {
        let (public_key, signature) = case;
        assert!(!same(msg(), public_key.clone(), signature.clone()), "case {}", i);
        assert!(same_root(msg(), public_key, signature).is_none(), "case {}", i);
        i += 1;
    }
}

#[test]
fn test_probe_matches_reference_verdict() {
    assert_probe_root_is_key(bramble_data());
    assert_probe_root_is_key(generated_data());
}

#[test]
fn test_root_matches_reference_on_random_data_a() {
    assert_same_root_on_random_data(0);
}

#[test]
fn test_root_matches_reference_on_random_data_b() {
    assert_same_root_on_random_data(8);
}

#[test]
fn test_root_matches_reference_on_edge_values() {
    assert!(same_root(0, array![0, 0], zeros(491)).is_some());
    let mut largest = array![];
    for _ in 0..491_u32 {
        largest.append(MAX_U128);
    }
    assert!(same_root(-1, array![MAX_U128, MAX_U128], largest).is_some());
    assert!(same_root(-1, public_key_a(), signature_a()).is_some());
}
