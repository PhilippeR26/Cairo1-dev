// SPDX-License-Identifier: MIT
// See THIRD_PARTY_NOTICES.md.

use corelib_imports::bounded_int::{BoundedInt, downcast, upcast};
use falcon::hash_to_point::PoseidonHashToPointImpl;
use falcon::ntt::ntt_fast;
use falcon::packing::unpack_public_key;
use falcon::zq::{Zq, mul_mod, sub_mod};
use openzeppelin_account::Falcon512SignatureVerifier;

/// Felts of a packed polynomial: the public key, s1 and the hint.
pub const PUBLIC_KEY_FELTS: u32 = 29;
/// s1 (29), the salt length (1), the salt (2) and the hint (29).
pub const SIGNATURE_FELTS: u32 = 61;

const SALT_LENGTH_INDEX: u32 = 29;
const SALT_LENGTH: felt252 = 2;
const SALT_INDEX: u32 = 30;
const HINT_INDEX: u32 = 32;

/// q^9 and q^8, with q = 12289: the bounds of a canonical 128-bit half (nine or eight digits).
const Q9: u128 = 6392178558614694273495691177456939009;
const Q8: u128 = 520154492522963160020806508052481;

/// Bound of ||c - hint||^2 + ||s1||^2 for Falcon-512.
const SIG_BOUND_512: u64 = 34034726;
const Q_FELT252: felt252 = 12289;

/// [0, (q - 1) / 2].
type ZqLow = BoundedInt<0, 6144>;

pub impl Falcon512PoseidonVerifier of Falcon512SignatureVerifier {
    /// True only for the 61 canonical felts of a valid signature. Never panics.
    fn verify(message_hash: felt252, public_key: Span<felt252>, signature: Span<felt252>) -> bool {
        if public_key.len() != PUBLIC_KEY_FELTS || signature.len() != SIGNATURE_FELTS {
            return false;
        }
        if *signature.at(SALT_LENGTH_INDEX) != SALT_LENGTH {
            return false;
        }
        let packed_s1 = signature.slice(0, PUBLIC_KEY_FELTS);
        let salt = signature.slice(SALT_INDEX, 2);
        let packed_hint = signature.slice(HINT_INDEX, PUBLIC_KEY_FELTS);

        // After this check, the decoding cannot panic.
        if !is_canonical(public_key) || !is_canonical(packed_s1) || !is_canonical(packed_hint) {
            return false;
        }

        let pk_ntt = unpack_public_key(public_key);
        let s1 = unpack_public_key(packed_s1);
        let mul_hint = unpack_public_key(packed_hint);
        let msg_point = PoseidonHashToPointImpl::hash_to_point(array![message_hash].span(), salt);
        check_relation(s1.span(), pk_ntt.span(), mul_hint.span(), msg_point.span())
    }

    /// 29 canonical felts, not all zero.
    fn is_valid_public_key(public_key: Span<felt252>) -> bool {
        if public_key.len() != PUBLIC_KEY_FELTS || !is_canonical(public_key) {
            return false;
        }
        for value in public_key {
            if *value != 0 {
                return true;
            }
        }
        false
    }
}

/// Felts 0 to 27: both halves below q^9. Felt 28: high half zero, low half below q^8.
fn is_canonical(packed: Span<felt252>) -> bool {
    if packed.len() != PUBLIC_KEY_FELTS {
        return false;
    }
    let mut index = 0;
    for felt in packed {
        let value: u256 = (*felt).into();
        if index < PUBLIC_KEY_FELTS - 1 {
            if value.low >= Q9 || value.high >= Q9 {
                return false;
            }
        } else if value.high != 0 || value.low >= Q8 {
            return false;
        }
        index += 1;
    }
    true
}

/// The squared centered norm of one coefficient.
fn center_and_square(coeff: Zq) -> felt252 {
    match downcast::<Zq, ZqLow>(coeff) {
        Some(low) => {
            let x: felt252 = upcast(low);
            x * x
        },
        None => {
            let x: felt252 = upcast(coeff);
            let centered = Q_FELT252 - x;
            centered * centered
        },
    }
}

/// NTT(s1)[i] * h_ntt[i] == NTT(hint)[i] for every i, and
/// ||msg_point - hint||^2 + ||s1||^2 <= SIG_BOUND_512. Each span holds 512 coefficients.
fn check_relation(s1: Span<Zq>, pk_ntt: Span<Zq>, mul_hint: Span<Zq>, msg_point: Span<Zq>) -> bool {
    let s1_ntt = ntt_fast(s1);
    let hint_ntt = ntt_fast(mul_hint);

    let mut s1_ntt_iter = s1_ntt.span();
    let mut pk_ntt_iter = pk_ntt;
    let mut hint_ntt_iter = hint_ntt.span();
    let mut msg_iter = msg_point;
    let mut hint_iter = mul_hint;
    let mut s1_iter = s1;

    let mut acc: felt252 = 0;
    while let Some(s1n_box) = s1_ntt_iter.multi_pop_front::<8>() {
        let [s1n0, s1n1, s1n2, s1n3, s1n4, s1n5, s1n6, s1n7] = s1n_box.unbox();
        let [pkn0, pkn1, pkn2, pkn3, pkn4, pkn5, pkn6, pkn7] = pk_ntt_iter
            .multi_pop_front::<8>()
            .unwrap()
            .unbox();
        let [hn0, hn1, hn2, hn3, hn4, hn5, hn6, hn7] = hint_ntt_iter
            .multi_pop_front::<8>()
            .unwrap()
            .unbox();
        let [msg0, msg1, msg2, msg3, msg4, msg5, msg6, msg7] = msg_iter
            .multi_pop_front::<8>()
            .unwrap()
            .unbox();
        let [hint0, hint1, hint2, hint3, hint4, hint5, hint6, hint7] = hint_iter
            .multi_pop_front::<8>()
            .unwrap()
            .unbox();
        let [s1v0, s1v1, s1v2, s1v3, s1v4, s1v5, s1v6, s1v7] = s1_iter
            .multi_pop_front::<8>()
            .unwrap()
            .unbox();

        if mul_mod(s1n0, pkn0) != hn0 {
            return false;
        }
        if mul_mod(s1n1, pkn1) != hn1 {
            return false;
        }
        if mul_mod(s1n2, pkn2) != hn2 {
            return false;
        }
        if mul_mod(s1n3, pkn3) != hn3 {
            return false;
        }
        if mul_mod(s1n4, pkn4) != hn4 {
            return false;
        }
        if mul_mod(s1n5, pkn5) != hn5 {
            return false;
        }
        if mul_mod(s1n6, pkn6) != hn6 {
            return false;
        }
        if mul_mod(s1n7, pkn7) != hn7 {
            return false;
        }

        acc += center_and_square(sub_mod(msg0, hint0))
            + center_and_square(s1v0)
            + center_and_square(sub_mod(msg1, hint1))
            + center_and_square(s1v1)
            + center_and_square(sub_mod(msg2, hint2))
            + center_and_square(s1v2)
            + center_and_square(sub_mod(msg3, hint3))
            + center_and_square(s1v3)
            + center_and_square(sub_mod(msg4, hint4))
            + center_and_square(s1v4)
            + center_and_square(sub_mod(msg5, hint5))
            + center_and_square(s1v5)
            + center_and_square(sub_mod(msg6, hint6))
            + center_and_square(s1v6)
            + center_and_square(sub_mod(msg7, hint7))
            + center_and_square(s1v7);
    }

    let norm: Option<u64> = acc.try_into();
    match norm {
        Some(norm) => norm <= SIG_BOUND_512,
        None => false,
    }
}
