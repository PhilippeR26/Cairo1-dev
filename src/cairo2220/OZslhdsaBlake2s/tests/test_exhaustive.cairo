// Every 32-bit word of the signature and of the key matters: flipping the lowest bit of any word of
// signature_a() or of key A makes the optimized verifier refuse. An optimization that stops reading
// a word fails here. The tests are long: they run with --include-ignored.

use oz_slh_dsa_blake2s::verifier::SlhDsaBlake2sVerifier;
use crate::reference_data::{msg, public_key_a, signature_a};
use crate::utils::flip_word_bit;

/// Flips, one at a time, each of the four words of the signature felts 50 * k to
/// min(50 * k + 49, 490). The optimized verifier must refuse every result.
fn assert_every_word_matters(k: u32) {
    let key = public_key_a();
    let sig = signature_a();
    let first = 50 * k;
    let last = if first + 49 > 490 {
        490
    } else {
        first + 49
    };
    for index in first..last + 1 {
        for word in 0..4_u32 {
            let flipped = flip_word_bit(sig.span(), index, word);
            let valid = SlhDsaBlake2sVerifier::verify(msg(), key.span(), flipped.span());
            assert!(!valid, "signature felt {} word {}", index, word);
        }
    }
}

/// Flips, one at a time, each of the four words of the two felts of key A.
fn assert_every_key_word_matters() {
    let key = public_key_a();
    let sig = signature_a();
    for index in 0..2_u32 {
        for word in 0..4_u32 {
            let flipped = flip_word_bit(key.span(), index, word);
            let valid = SlhDsaBlake2sVerifier::verify(msg(), flipped.span(), sig.span());
            assert!(!valid, "key felt {} word {}", index, word);
        }
    }
}

#[test]
#[ignore]
fn test_every_word_matters_0() {
    assert_every_key_word_matters();
    assert_every_word_matters(0);
}

#[test]
#[ignore]
fn test_every_word_matters_1() {
    assert_every_word_matters(1);
}

#[test]
#[ignore]
fn test_every_word_matters_2() {
    assert_every_word_matters(2);
}

#[test]
#[ignore]
fn test_every_word_matters_3() {
    assert_every_word_matters(3);
}

#[test]
#[ignore]
fn test_every_word_matters_4() {
    assert_every_word_matters(4);
}

#[test]
#[ignore]
fn test_every_word_matters_5() {
    assert_every_word_matters(5);
}

#[test]
#[ignore]
fn test_every_word_matters_6() {
    assert_every_word_matters(6);
}

#[test]
#[ignore]
fn test_every_word_matters_7() {
    assert_every_word_matters(7);
}

#[test]
#[ignore]
fn test_every_word_matters_8() {
    assert_every_word_matters(8);
}

#[test]
#[ignore]
fn test_every_word_matters_9() {
    assert_every_word_matters(9);
}
