// SPDX-License-Identifier: MIT
// See THIRD_PARTY_NOTICES.md.

//! SLH-BLAKE2s-128s verification. NOT STANDARD: FIPS 205's 128s structure, with every hash a
//! BLAKE2s-256 of `8 || 'SLH-X/v0' || inputs` and a 20-byte address. Signed message:
//! `0x00 || 29 || 'STARKNET/ACCOUNT-SIGNATURE/v0' || the hash as 32 big-endian bytes`. Each felt
//! holds 16 bytes as a little-endian u128.

use core::blake::{blake2s_compress, blake2s_finalize};
use core::integer::u128_byte_reverse;
use corelib_imports::bounded_int::{BoundedInt, DivRemHelper, UnitInt, bounded_int_div_rem, upcast};
use crate::signature_verifier::{SlhDsaSignatureVerifier, is_valid_slh_dsa_public_key};

/// BLAKE2s-256 IV with parameter word 0 (digest length 32, fanout 1, depth 1) folded in.
const BLAKE2S_256_IV: [u32; 8] = [
    0x6b08e647, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

// The framing as little-endian words: the tag length 8, then 'SLH-' and 'X/v0'.
const TAG_LEN: u32 = 8;
const TAG_PREFIX: u32 = 0x2d484c53;
const F_TAG: u32 = 0x30762f46;
const H_TAG: u32 = 0x30762f48;
const T_TAG: u32 = 0x30762f54;
const D_TAG: u32 = 0x30762f44;

#[derive(Copy, Drop)]
struct Node {
    w0: u32,
    w1: u32,
    w2: u32,
    w3: u32,
}

/// Five words: layer | type << 16, tree low, tree high, key pair | (chain or height) << 16, hash
/// or index.
#[derive(Copy, Drop)]
struct Adrs {
    w0: u32,
    w1: u32,
    w2: u32,
    w3: u32,
    w4: u32,
}

fn adrs(
    layer: u32, tree: u64, kind: u32, keypair: u32, chain_or_height: u32, hash_or_index: u32,
) -> Adrs {
    let two32: NonZero<u64> = 0x100000000_u64.try_into().unwrap();
    let (high, low) = DivRem::div_rem(tree, two32);
    Adrs {
        w0: layer + kind * 0x10000,
        w1: low.try_into().unwrap(),
        w2: high.try_into().unwrap(),
        w3: keypair + chain_or_height * 0x10000,
        w4: hash_or_index,
    }
}

type Word = BoundedInt<0, 0xffffffff>;
type Below2Pow64 = BoundedInt<0, 0xffffffffffffffff>;
type Below2Pow96 = BoundedInt<0, 0xffffffffffffffffffffffff>;
type Two32 = UnitInt<0x100000000>;
const NZ_TWO32: NonZero<Two32> = 0x100000000;

impl DivRemU128By32 of DivRemHelper<u128, Two32> {
    type DivT = Below2Pow96;
    type RemT = Word;
}

impl DivRemU96By32 of DivRemHelper<Below2Pow96, Two32> {
    type DivT = Below2Pow64;
    type RemT = Word;
}

impl DivRemU64By32 of DivRemHelper<Below2Pow64, Two32> {
    type DivT = Word;
    type RemT = Word;
}

#[inline(always)]
fn split_u128(value: u128) -> Node {
    let (rest, w0) = bounded_int_div_rem(value, NZ_TWO32);
    let (rest, w1) = bounded_int_div_rem(rest, NZ_TWO32);
    let (w3, w2) = bounded_int_div_rem(rest, NZ_TWO32);
    Node { w0: upcast(w0), w1: upcast(w1), w2: upcast(w2), w3: upcast(w3) }
}

#[inline(always)]
fn digest_node(state: Box<[u32; 8]>) -> Node {
    let [d0, d1, d2, d3, _, _, _, _] = state.unbox();
    Node { w0: d0, w1: d1, w2: d2, w3: d3 }
}

fn node_to_u128(node: Node) -> u128 {
    node.w0.into()
        + node.w1.into() * 0x100000000
        + node.w2.into() * 0x10000000000000000
        + node.w3.into() * 0x1000000000000000000000000
}

#[inline(always)]
fn f_hash(pk_seed: Node, a: Adrs, value: Node) -> Node {
    let block = [
        TAG_LEN, TAG_PREFIX, F_TAG, pk_seed.w0, pk_seed.w1, pk_seed.w2, pk_seed.w3, a.w0, a.w1,
        a.w2, a.w3, a.w4, value.w0, value.w1, value.w2, value.w3,
    ];
    digest_node(blake2s_finalize(BoxTrait::new(BLAKE2S_256_IV), 64, BoxTrait::new(block)))
}

#[inline(always)]
fn h_hash(pk_seed: Node, a: Adrs, left: Node, right: Node) -> Node {
    let first = [
        TAG_LEN, TAG_PREFIX, H_TAG, pk_seed.w0, pk_seed.w1, pk_seed.w2, pk_seed.w3, a.w0, a.w1,
        a.w2, a.w3, a.w4, left.w0, left.w1, left.w2, left.w3,
    ];
    let second = [right.w0, right.w1, right.w2, right.w3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let state = blake2s_compress(BoxTrait::new(BLAKE2S_256_IV), 64, BoxTrait::new(first));
    digest_node(blake2s_finalize(state, 80, BoxTrait::new(second)))
}

fn t_hash(pk_seed: Node, a: Adrs, mut values: Span<Node>) -> Node {
    let total_bytes = 48 + values.len() * 16;
    let mut words = array![
        TAG_LEN, TAG_PREFIX, T_TAG, pk_seed.w0, pk_seed.w1, pk_seed.w2, pk_seed.w3, a.w0, a.w1,
        a.w2, a.w3, a.w4,
    ];
    while let Some(value) = values.pop_front() {
        words.append(*value.w0);
        words.append(*value.w1);
        words.append(*value.w2);
        words.append(*value.w3);
    }
    while words.len() % 16 != 0 {
        words.append(0);
    }
    let mut remaining = words.len() / 16;
    let mut blocks = words.span();
    let mut state = BoxTrait::new(BLAKE2S_256_IV);
    let mut count = 0;
    while let Some(block) = blocks.multi_pop_front::<16>() {
        remaining -= 1;
        if remaining == 0 {
            state = blake2s_finalize(state, total_bytes, *block);
        } else {
            count += 64;
            state = blake2s_compress(state, count, *block);
        }
    }
    digest_node(state)
}

type Byte = BoundedInt<0, 0xff>;
type Half = BoundedInt<0, 0xffff>;
type Below2Pow24 = BoundedInt<0, 0xffffff>;
const NZ_TWO16: NonZero<UnitInt<0x10000>> = 0x10000;
const NZ_TWO8: NonZero<UnitInt<0x100>> = 0x100;

impl DivRemU32By16 of DivRemHelper<u32, UnitInt<0x10000>> {
    type DivT = Half;
    type RemT = Half;
}

impl DivRemHalfBy8 of DivRemHelper<Half, UnitInt<0x100>> {
    type DivT = Byte;
    type RemT = Byte;
}

impl DivRemU32By8 of DivRemHelper<u32, UnitInt<0x100>> {
    type DivT = Below2Pow24;
    type RemT = Byte;
}

#[inline(always)]
fn cut_low_byte(word: u32) -> (u32, u32) {
    let (high, low) = bounded_int_div_rem(word, NZ_TWO8);
    (upcast(high), upcast(low))
}

#[inline(always)]
fn append_bytes(ref out: Array<u32>, word: u32) {
    let (high, low) = bounded_int_div_rem(word, NZ_TWO16);
    let (b1, b0) = bounded_int_div_rem(low, NZ_TWO8);
    let (b3, b2) = bounded_int_div_rem(high, NZ_TWO8);
    out.append(upcast(b0));
    out.append(upcast(b1));
    out.append(upcast(b2));
    out.append(upcast(b3));
}

// M starts at byte 60 of H_msg's input: 0x00, 29, 'ST' end the first block; the second holds
// 'ARKNET/ACCOUNT-SIGNATURE', then '/v0' and the hash.
const MESSAGE_WORD_15: u32 = 0x54531d00;
const CONTEXT_WORDS: [u32; 6] = [
    0x4e4b5241, 0x412f5445, 0x554f4343, 0x532d544e, 0x414e4749, 0x45525554,
];
const CONTEXT_TAIL: u32 = 0x0030762f;

/// One BLAKE2s, no MGF1. Returns 32 bytes, one per `u32`; the digest is the first 30.
fn h_msg(message_hash: felt252, randomizer: Node, pk_seed: Node, pk_root: Node) -> Array<u32> {
    let message: u256 = message_hash.into();
    // The hash starts one byte into a word: block word 7 + k holds the high 24 bits of hash word k
    // and the low byte of hash word k + 1.
    let high = split_u128(u128_byte_reverse(message.high));
    let low = split_u128(u128_byte_reverse(message.low));
    let (q0, r0) = cut_low_byte(high.w0);
    let (q1, r1) = cut_low_byte(high.w1);
    let (q2, r2) = cut_low_byte(high.w2);
    let (q3, r3) = cut_low_byte(high.w3);
    let (q4, r4) = cut_low_byte(low.w0);
    let (q5, r5) = cut_low_byte(low.w1);
    let (q6, r6) = cut_low_byte(low.w2);
    let (q7, r7) = cut_low_byte(low.w3);
    let [c0, c1, c2, c3, c4, c5] = CONTEXT_WORDS;
    let first = [
        TAG_LEN, TAG_PREFIX, D_TAG, randomizer.w0, randomizer.w1, randomizer.w2, randomizer.w3,
        pk_seed.w0, pk_seed.w1, pk_seed.w2, pk_seed.w3, pk_root.w0, pk_root.w1, pk_root.w2,
        pk_root.w3, MESSAGE_WORD_15,
    ];
    let second = [
        c0, c1, c2, c3, c4, c5, CONTEXT_TAIL + r0 * 0x1000000, q0 + r1 * 0x1000000,
        q1 + r2 * 0x1000000, q2 + r3 * 0x1000000, q3 + r4 * 0x1000000, q4 + r5 * 0x1000000,
        q5 + r6 * 0x1000000, q6 + r7 * 0x1000000, q7, 0,
    ];
    let state = blake2s_compress(BoxTrait::new(BLAKE2S_256_IV), 64, BoxTrait::new(first));
    let [d0, d1, d2, d3, d4, d5, d6, d7] = blake2s_finalize(state, 123, BoxTrait::new(second))
        .unbox();

    let mut out = array![];
    append_bytes(ref out, d0);
    append_bytes(ref out, d1);
    append_bytes(ref out, d2);
    append_bytes(ref out, d3);
    append_bytes(ref out, d4);
    append_bytes(ref out, d5);
    append_bytes(ref out, d6);
    append_bytes(ref out, d7);
    out
}

pub const PUBKEY_FELTS: u32 = 2;
pub const SIG_FELTS: u32 = 491;

const FORS_TREES: u32 = 14;
const FORS_TREE_SIZE: u32 = 4096;
const HT_LAYERS: u32 = 7;
const TREE_MASK: u64 = 0x3fffffffffffff;
const LEAF_MASK: u32 = 0x1ff;

// Address types, already shifted into word 0, except FORS_TREE_KIND, given to `adrs`.
const WOTS_PK_KIND: u32 = 0x10000;
const TREE_KIND: u32 = 0x20000;
const FORS_TREE_KIND: u32 = 3;
const FORS_ROOTS_KIND: u32 = 0x40000;

fn fors_indices(md: Span<u32>) -> Array<u32> {
    let mut indices = array![];
    let mut i = 0;
    while i != 21 {
        let b0 = *md.at(i);
        let b1 = *md.at(i + 1);
        let b2 = *md.at(i + 2);
        indices.append(b0 * 16 + b1 / 16);
        indices.append((b1 % 16) * 256 + b2);
        i += 3;
    }
    indices
}

#[inline(always)]
fn append_wots_word(
    word: u32, ref digits: Array<u32>, ref checksum: u32, two8: NonZero<u32>, sixteen: NonZero<u32>,
) {
    let (rest, b0) = DivRem::div_rem(word, two8);
    let (rest, b1) = DivRem::div_rem(rest, two8);
    let (b3, b2) = DivRem::div_rem(rest, two8);
    let (d0, d1) = DivRem::div_rem(b0, sixteen);
    let (d2, d3) = DivRem::div_rem(b1, sixteen);
    let (d4, d5) = DivRem::div_rem(b2, sixteen);
    let (d6, d7) = DivRem::div_rem(b3, sixteen);
    digits.append(d0);
    digits.append(d1);
    digits.append(d2);
    digits.append(d3);
    digits.append(d4);
    digits.append(d5);
    digits.append(d6);
    digits.append(d7);
    checksum += 120 - d0 - d1 - d2 - d3 - d4 - d5 - d6 - d7;
}

fn wots_digits(message: Node) -> Array<u32> {
    let mut digits = array![];
    let mut checksum = 0;
    let two8: NonZero<u32> = 0x100_u32.try_into().unwrap();
    let sixteen: NonZero<u32> = 16_u32.try_into().unwrap();
    append_wots_word(message.w0, ref digits, ref checksum, two8, sixteen);
    append_wots_word(message.w1, ref digits, ref checksum, two8, sixteen);
    append_wots_word(message.w2, ref digits, ref checksum, two8, sixteen);
    append_wots_word(message.w3, ref digits, ref checksum, two8, sixteen);
    digits.append((checksum / 256) % 16);
    digits.append((checksum / 16) % 16);
    digits.append(checksum % 16);
    digits
}

/// PK.seed and address words 0 to 3, shared by the F steps of one WOTS chain.
#[derive(Copy, Drop)]
struct ChainKey {
    s0: u32,
    s1: u32,
    s2: u32,
    s3: u32,
    a0: u32,
    a1: u32,
    a2: u32,
    a3: u32,
}

#[inline(always)]
fn chain_step(
    key: Box<ChainKey>, iv: Box<[u32; 8]>, hash_word: u32, state: Box<[u32; 8]>,
) -> Box<[u32; 8]> {
    let k = key.unbox();
    let [v0, v1, v2, v3, _, _, _, _] = state.unbox();
    let block = [
        TAG_LEN, TAG_PREFIX, F_TAG, k.s0, k.s1, k.s2, k.s3, k.a0, k.a1, k.a2, k.a3, hash_word, v0,
        v1, v2, v3,
    ];
    blake2s_finalize(iv, 64, BoxTrait::new(block))
}

#[inline(always)]
fn next_node(ref signature: Span<felt252>) -> Option<Node> {
    let value: u128 = (*signature.pop_front()?).try_into()?;
    Some(split_u128(value))
}

fn hash_words() -> Span<u32> {
    array![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14].span()
}

#[inline(always)]
fn chain_end(key: Box<ChainKey>, mut words: Span<u32>, node: Node) -> Node {
    let mut state = BoxTrait::new([node.w0, node.w1, node.w2, node.w3, 0, 0, 0, 0]);
    let iv = BoxTrait::new(BLAKE2S_256_IV);
    while let Some(word) = words.pop_front() {
        state = chain_step(key, iv, *word, state);
    }
    digest_node(state)
}

#[inline(always)]
fn next_chain_end(
    ref signature: Span<felt252>,
    ref digits: Span<u32>,
    hash_words: Span<u32>,
    pk_seed: Node,
    a: Adrs,
    chain_word: u32,
) -> Option<Node> {
    let node = next_node(ref signature)?;
    let start = *digits.pop_front()?;
    let key = ChainKey {
        s0: pk_seed.w0,
        s1: pk_seed.w1,
        s2: pk_seed.w2,
        s3: pk_seed.w3,
        a0: a.w0,
        a1: a.w1,
        a2: a.w2,
        a3: a.w3 + chain_word,
    };
    let words = hash_words.slice(start, 15 - start);
    Some(chain_end(BoxTrait::new(key), words, node))
}

/// T_35, hashed as the chain ends come: block 0 holds the framing, PK.seed, the address and end
/// 0; blocks 1 to 8 four ends each; block 9 ends 33 and 34 (608 bytes in all).
fn wots_pk_from_sig(
    ref signature: Span<felt252>, message: Node, pk_seed: Node, a: Adrs,
) -> Option<Node> {
    let mut digits = wots_digits(message).span();
    let words = hash_words();
    let e0 = next_chain_end(ref signature, ref digits, words, pk_seed, a, 0)?;
    let block = [
        TAG_LEN, TAG_PREFIX, T_TAG, pk_seed.w0, pk_seed.w1, pk_seed.w2, pk_seed.w3,
        a.w0 + WOTS_PK_KIND, a.w1, a.w2, a.w3, 0, e0.w0, e0.w1, e0.w2, e0.w3,
    ];
    let mut state = blake2s_compress(BoxTrait::new(BLAKE2S_256_IV), 64, BoxTrait::new(block));
    let mut chain_word = 0x10000;
    let mut count = 128;
    while count != 640 {
        let e0 = next_chain_end(ref signature, ref digits, words, pk_seed, a, chain_word)?;
        let e1 = next_chain_end(
            ref signature, ref digits, words, pk_seed, a, chain_word + 0x10000,
        )?;
        let e2 = next_chain_end(
            ref signature, ref digits, words, pk_seed, a, chain_word + 0x20000,
        )?;
        let e3 = next_chain_end(
            ref signature, ref digits, words, pk_seed, a, chain_word + 0x30000,
        )?;
        let block = [
            e0.w0, e0.w1, e0.w2, e0.w3, e1.w0, e1.w1, e1.w2, e1.w3, e2.w0, e2.w1, e2.w2, e2.w3,
            e3.w0, e3.w1, e3.w2, e3.w3,
        ];
        state = blake2s_compress(state, count, BoxTrait::new(block));
        chain_word += 0x40000;
        count += 64;
    }
    let e33 = next_chain_end(ref signature, ref digits, words, pk_seed, a, 0x210000)?;
    let e34 = next_chain_end(ref signature, ref digits, words, pk_seed, a, 0x220000)?;
    let block = [
        e33.w0, e33.w1, e33.w2, e33.w3, e34.w0, e34.w1, e34.w2, e34.w3, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    Some(digest_node(blake2s_finalize(state, 608, BoxTrait::new(block))))
}

/// One level of an authentication path. `height_word` is address word 3 of the parent.
#[inline(always)]
fn climb(
    ref signature: Span<felt252>,
    pk_seed: Node,
    mut a: Adrs,
    height_word: u32,
    node: Node,
    node_index: u32,
    two: NonZero<u32>,
) -> Option<(Node, u32)> {
    let auth = next_node(ref signature)?;
    let (parent_index, is_right) = DivRem::div_rem(node_index, two);
    a.w3 = height_word;
    a.w4 = parent_index;
    let parent = if is_right == 0 {
        h_hash(pk_seed, a, node, auth)
    } else {
        h_hash(pk_seed, a, auth, node)
    };
    Some((parent, parent_index))
}

fn xmss_pk_from_sig(
    leaf_index: u32, ref signature: Span<felt252>, message: Node, pk_seed: Node, mut a: Adrs,
) -> Option<Node> {
    a.w3 = leaf_index;
    let node = wots_pk_from_sig(ref signature, message, pk_seed, a)?;

    a.w0 += TREE_KIND;
    let two: NonZero<u32> = 2_u32.try_into().unwrap();
    let (node, index) = climb(ref signature, pk_seed, a, 0x10000, node, leaf_index, two)?;
    let (node, index) = climb(ref signature, pk_seed, a, 0x20000, node, index, two)?;
    let (node, index) = climb(ref signature, pk_seed, a, 0x30000, node, index, two)?;
    let (node, index) = climb(ref signature, pk_seed, a, 0x40000, node, index, two)?;
    let (node, index) = climb(ref signature, pk_seed, a, 0x50000, node, index, two)?;
    let (node, index) = climb(ref signature, pk_seed, a, 0x60000, node, index, two)?;
    let (node, index) = climb(ref signature, pk_seed, a, 0x70000, node, index, two)?;
    let (node, index) = climb(ref signature, pk_seed, a, 0x80000, node, index, two)?;
    let (node, _) = climb(ref signature, pk_seed, a, 0x90000, node, index, two)?;
    Some(node)
}

fn fors_pk_from_sig(
    ref signature: Span<felt252>, md: Span<u32>, pk_seed: Node, mut a: Adrs,
) -> Option<Node> {
    let indices = fors_indices(md);
    let mut roots = array![];
    let two: NonZero<u32> = 2_u32.try_into().unwrap();
    let leaf = a.w3;
    let mut i = 0;
    while i != FORS_TREES {
        let index = i * FORS_TREE_SIZE + *indices.at(i);
        a.w3 = leaf;
        a.w4 = index;
        let node = f_hash(pk_seed, a, next_node(ref signature)?);
        let (node, index) = climb(ref signature, pk_seed, a, leaf + 0x10000, node, index, two)?;
        let (node, index) = climb(ref signature, pk_seed, a, leaf + 0x20000, node, index, two)?;
        let (node, index) = climb(ref signature, pk_seed, a, leaf + 0x30000, node, index, two)?;
        let (node, index) = climb(ref signature, pk_seed, a, leaf + 0x40000, node, index, two)?;
        let (node, index) = climb(ref signature, pk_seed, a, leaf + 0x50000, node, index, two)?;
        let (node, index) = climb(ref signature, pk_seed, a, leaf + 0x60000, node, index, two)?;
        let (node, index) = climb(ref signature, pk_seed, a, leaf + 0x70000, node, index, two)?;
        let (node, index) = climb(ref signature, pk_seed, a, leaf + 0x80000, node, index, two)?;
        let (node, index) = climb(ref signature, pk_seed, a, leaf + 0x90000, node, index, two)?;
        let (node, index) = climb(ref signature, pk_seed, a, leaf + 0xa0000, node, index, two)?;
        let (node, index) = climb(ref signature, pk_seed, a, leaf + 0xb0000, node, index, two)?;
        let (node, _) = climb(ref signature, pk_seed, a, leaf + 0xc0000, node, index, two)?;
        roots.append(node);
        i += 1;
    }
    a.w0 = FORS_ROOTS_KIND;
    a.w3 = leaf;
    a.w4 = 0;
    Some(t_hash(pk_seed, a, roots.span()))
}

fn read_be_u64(mut bytes: Span<u32>) -> u64 {
    let mut value: u64 = 0;
    while let Some(byte) = bytes.pop_front() {
        value = value * 256 + (*byte).into();
    }
    value
}

fn read_be_u32(mut bytes: Span<u32>) -> u32 {
    let mut value: u32 = 0;
    while let Some(byte) = bytes.pop_front() {
        value = value * 256 + *byte;
    }
    value
}

fn hypertree_root(
    ref signature: Span<felt252>,
    message: Node,
    pk_seed: Node,
    mut tree_index: u64,
    mut leaf_index: u32,
) -> Option<Node> {
    let mut node = xmss_pk_from_sig(
        leaf_index, ref signature, message, pk_seed, adrs(0, tree_index, 0, 0, 0, 0),
    )?;
    let mut layer = 1;
    while layer != HT_LAYERS {
        leaf_index = (tree_index % 512).try_into().unwrap();
        tree_index /= 512;
        node =
            xmss_pk_from_sig(
                leaf_index, ref signature, node, pk_seed, adrs(layer, tree_index, 0, 0, 0, 0),
            )?;
        layer += 1;
    }
    Some(node)
}

/// The FORS public key and the hypertree root, or `None` for a wrong length or a felt not below
/// 2^128. The signature is valid when the root equals `PK.root`.
pub fn fors_pk_and_root(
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
    let pk_seed = split_u128(pk_seed);
    let pk_root = split_u128(pk_root);
    let mut signature = signature;
    let randomizer = next_node(ref signature)?;

    let digest = h_msg(message_hash, randomizer, pk_seed, pk_root);
    let tree_index = read_be_u64(digest.span().slice(21, 7)) & TREE_MASK;
    let leaf_index = read_be_u32(digest.span().slice(28, 2)) & LEAF_MASK;

    let a = adrs(0, tree_index, FORS_TREE_KIND, leaf_index, 0, 0);
    let fors_pk = fors_pk_from_sig(ref signature, digest.span().slice(0, 21), pk_seed, a)?;
    let root = hypertree_root(ref signature, fors_pk, pk_seed, tree_index, leaf_index)?;
    Some((node_to_u128(fors_pk), node_to_u128(root)))
}

/// Does not refuse the zero key: the account does, with `is_valid_public_key`.
pub impl SlhBlake2s128sVerifier of SlhDsaSignatureVerifier {
    fn verify(message_hash: felt252, public_key: Span<felt252>, signature: Span<felt252>) -> bool {
        match fors_pk_and_root(message_hash, public_key, signature) {
            Some((_, root)) => root.into() == *public_key.at(1),
            None => false,
        }
    }

    fn is_valid_public_key(public_key: Span<felt252>) -> bool {
        is_valid_slh_dsa_public_key(public_key)
    }
}
