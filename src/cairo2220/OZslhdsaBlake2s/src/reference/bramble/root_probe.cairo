// SPDX-License-Identifier: MIT
// Copyright (c) 2026 OpenZeppelin
// Origin: Bramble (https://github.com/starknet-innovation/bramble), commit
// 18fe190ef13b22e287363ffc1c9a18c5cc75e4ef, file
// research/pq-accounts/crates/slh_dsa_blake2s_128s/src/lib.cairo. See THIRD_PARTY_NOTICES.md.
// Derived from the body of Bramble's `verify` (l. 466-509): the same steps, which call Bramble's
// own functions in the parent module. It returns `None` where Bramble returns `false`, and the FORS
// public key and the hypertree root instead of comparing the root with the key. Test use only: it
// lets the tests compare the roots of the optimized verifier with Bramble's, on any data.

use super::{
    FORS_SIG_NODES, FORS_TREE_WORD, HT_SIG_OFFSET, LEAF_MASK, Node, PUBKEY_FELTS, SIG_FELTS,
    TREE_MASK, compute_prefix_state, decode_signature, fors_pk_from_sig, h_msg, hypertree_root,
    layer_address, read_be_u32, read_be_u64, split_u128, swap16,
};

/// Joins the four words of a node into the 16-byte value of one felt: the inverse of Bramble's
/// `split_u128`.
fn node_to_u128(node: Node) -> u128 {
    node.w0.into()
        + node.w1.into() * 0x100000000
        + node.w2.into() * 0x10000000000000000
        + node.w3.into() * 0x1000000000000000000000000
}

/// Returns Bramble's FORS public key and hypertree root, each as the 16-byte value of one felt, or
/// `None` where Bramble's `verify` returns `false` before it computes them.
pub fn reference_fors_pk_and_root(
    message_hash: felt252, public_key: Span<felt252>, signature: Span<felt252>,
) -> Option<(u128, u128)> {
    if public_key.len() != PUBKEY_FELTS || signature.len() != SIG_FELTS {
        return None;
    }
    let pk_seed: u128 = match (*public_key.at(0)).try_into() {
        Some(value) => value,
        None => { return None; },
    };
    let pk_root: u128 = match (*public_key.at(1)).try_into() {
        Some(value) => value,
        None => { return None; },
    };
    let two32: NonZero<u128> = 0x100000000_u128.try_into().unwrap();
    let signature = match decode_signature(signature, two32) {
        Some(value) => value,
        None => { return None; },
    };
    let pk_seed = split_u128(pk_seed, two32);
    let pk_root = split_u128(pk_root, two32);

    let digest = h_msg(message_hash, *signature.at(0), pk_seed, pk_root);
    let prefix = compute_prefix_state(pk_seed);
    let tree_index = read_be_u64(digest.span().slice(21, 7)) & TREE_MASK;
    let leaf_index = read_be_u32(digest.span().slice(28, 2)) & LEAF_MASK;

    let two8: NonZero<u32> = 0x100_u32.try_into().unwrap();
    let mut a = layer_address(0, tree_index, two8);
    a.kind = FORS_TREE_WORD;
    a.key_pair = swap16(leaf_index, two8);
    let fors_pk = fors_pk_from_sig(
        signature.span().slice(1, FORS_SIG_NODES), digest.span().slice(0, 21), prefix, a,
    );
    let root = hypertree_root(
        signature.span().slice(HT_SIG_OFFSET, SIG_FELTS - HT_SIG_OFFSET),
        fors_pk,
        prefix,
        tree_index,
        leaf_index,
    );
    Some((node_to_u128(fors_pk), node_to_u128(root)))
}
