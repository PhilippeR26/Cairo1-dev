// SPDX-License-Identifier: MIT
// Copyright (c) 2026 OpenZeppelin
// Origin: Bramble (https://github.com/starknet-innovation/bramble), commit
// 18fe190ef13b22e287363ffc1c9a18c5cc75e4ef, file
// research/pq-accounts/crates/slh_dsa_blake2s_128s/src/lib.cairo, through the optimized copy of
// the OZslhdsaBlake2s package. Scheme: https://github.com/starkware-libs/starknet-l1, commit
// 3de81e730c7a78e5ec18a605cc8b45ff1ed952b2, crate ledger_core (no code copied).
// See THIRD_PARTY_NOTICES.md.
// NOT AUDITED.
// Changes, for the SLH-BLAKE2s-128s scheme: every hash starts with the framing `8 || 'SLH-X/v0'`
// (X = F, H, T or D); the address is 5 little-endian words instead of FIPS 205's 32 bytes, so no
// byte swap; F is one block, H two, T_l 48 + 16 l bytes; H_msg is one hash with no MGF1, over the
// account's context `STARKNET/ACCOUNT-SIGNATURE/v0`; the shared first block `PK.seed || 0^48` is
// gone, since the tag comes first. Kept from the optimized copy: the bounded-integer splits, the
// boxed chain loop, the streamed T_35, the unrolled authentication paths, the signature read where
// it is used. Changes of structure: no `fixtures` module; the import of the verifier trait; the
// body of Bramble's `verify` is the function `fors_pk_and_root`, which returns the FORS public key
// and the hypertree root; `verify` compares that root with the key.

//! SLH-BLAKE2s-128s signature verification — NOT STANDARD.
//!
//! The structure and parameters of FIPS 205's SLH-DSA-128s, with every hash a BLAKE2s-256 of
//! `tag length || 8-byte tag || inputs` and a 20-byte address. The verifier checks the pure
//! interface over `M = 0x00 || 29 || 'STARKNET/ACCOUNT-SIGNATURE/v0' || the hash as 32 big-endian
//! bytes`. It uses Starknet's native `blake2s_compress`/`blake2s_finalize` libfuncs.
//!
//! Each 16-byte string is encoded as one felt holding the string's bytes in little-endian order,
//! so splitting a felt into four `u32`s yields BLAKE2s's little-endian message words directly.
//! Every element must fit in `u128`.

use core::blake::{blake2s_compress, blake2s_finalize};
use core::integer::u128_byte_reverse;
use crate::signature_verifier::{SlhDsaSignatureVerifier, is_valid_slh_dsa_public_key};

/// BLAKE2s-256 initial state: the IV with parameter block word 0 (digest length 32,
/// no key, fanout 1, depth 1) folded in.
const BLAKE2S_256_IV: [u32; 8] = [
    0x6b08e647, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

// Every hash is BLAKE2s-256 of `tag length || tag || inputs`: the tag length 8 as 4 little-endian
// bytes, then the 8-byte tag `SLH-X/v0`. As little-endian words: 8, 'SLH-', 'X/v0'.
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

/// The 20-byte address as five little-endian words: layer | type << 16, the tree's low and high
/// 32 bits, key pair | (chain or height) << 16, then the hash address or tree index.
#[derive(Copy, Drop)]
struct Adrs {
    w0: u32,
    w1: u32,
    w2: u32,
    w3: u32,
    w4: u32,
}

/// Builds an address from its fields. Each field but the tree and the last word is below 2^16.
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

// Gas log row 6 of OZslhdsaBlake2s, kept: `split_u128` divides with bounded integers. The compiler
// knows the bounds of each quotient and remainder, so the words need no check.
// Safe: the same three divisions by 2^32, with the same quotients and remainders.
use corelib_imports::bounded_int::{BoundedInt, DivRemHelper, UnitInt, bounded_int_div_rem, upcast};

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

/// Joins the four words of a node into the 16-byte value of one felt: the inverse of
/// `split_u128`.
fn node_to_u128(node: Node) -> u128 {
    node.w0.into()
        + node.w1.into() * 0x100000000
        + node.w2.into() * 0x10000000000000000
        + node.w3.into() * 0x1000000000000000000000000
}

/// `F`: one block, `8 || 'SLH-F/v0' || PK.seed || ADRS || value` (64 bytes).
#[inline(always)]
fn f_hash(pk_seed: Node, a: Adrs, value: Node) -> Node {
    let block = [
        TAG_LEN, TAG_PREFIX, F_TAG, pk_seed.w0, pk_seed.w1, pk_seed.w2, pk_seed.w3, a.w0, a.w1,
        a.w2, a.w3, a.w4, value.w0, value.w1, value.w2, value.w3,
    ];
    digest_node(blake2s_finalize(BoxTrait::new(BLAKE2S_256_IV), 64, BoxTrait::new(block)))
}

/// `H`: two blocks, `8 || 'SLH-H/v0' || PK.seed || ADRS || left`, then `right` and 12 zero words
/// (80 bytes).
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

/// `T_l` over `8 || 'SLH-T/v0' || PK.seed || ADRS || values` (48 + 16 l bytes), zero-padded to
/// whole blocks.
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

// Gas log row 12 of OZslhdsaBlake2s, adapted: H_msg without byte loops. The hash's bytes come
// from the byte-reversed halves of the message hash (`u128_byte_reverse`), cut at their low byte
// with bounded divisions, because they start one byte into a word; the digest bytes come from
// bounded divisions too.
// Safe: the same 2 blocks (123 bytes) as the scheme's H_msg, and its 32 output bytes in order.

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

/// Splits a word into the 24 bits above its low byte, and its low byte.
#[inline(always)]
fn cut_low_byte(word: u32) -> (u32, u32) {
    let (high, low) = bounded_int_div_rem(word, NZ_TWO8);
    (upcast(high), upcast(low))
}

/// Appends the four bytes of a little-endian word, low byte first.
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

// The signed message M = 0x00 || 29 || 'STARKNET/ACCOUNT-SIGNATURE/v0' || the hash (32 big-endian
// bytes) starts at byte 60 of H_msg's input: word 15 of the first block holds 0x00, 29, 'S', 'T';
// the second block holds 'ARKNET/ACCOUNT-SIGNATURE' (words 0 to 5), then '/v0' and the hash.
const MESSAGE_WORD_15: u32 = 0x54531d00;
const CONTEXT_WORDS: [u32; 6] = [
    0x4e4b5241, 0x412f5445, 0x554f4343, 0x532d544e, 0x414e4749, 0x45525554,
];
const CONTEXT_TAIL: u32 = 0x0030762f;

/// `H_msg`: BLAKE2s-256(8 || 'SLH-D/v0' || R || PK.seed || PK.root || M), one hash, no MGF1.
/// Returns its 32 output bytes, one per `u32`: the digest is the first 30.
fn h_msg(message_hash: felt252, randomizer: Node, pk_seed: Node, pk_root: Node) -> Array<u32> {
    let message: u256 = message_hash.into();
    // Byte-reversed, each half of the big-endian hash reads as little-endian words: the bytes
    // B0..B15 of `high`, then B16..B31 of `low`. Word k is q_k * 2^8 + r_k, where r_k is its low
    // byte. Shifted by one byte, block word 7 + k holds q_k and the next word's r_(k+1).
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

/// Number of felts in a public key: `PK.seed || PK.root`, one 16-byte value per felt.
pub const PUBKEY_FELTS: u32 = 2;
/// Number of felts in a signature: 7,856 bytes as 491 16-byte values.
pub const SIG_FELTS: u32 = 491;

const FORS_TREES: u32 = 14;
const FORS_TREE_SIZE: u32 = 4096;
const HT_LAYERS: u32 = 7;
const TREE_MASK: u64 = 0x3fffffffffffff;
const LEAF_MASK: u32 = 0x1ff;

// Address types, in the high half of address word 0 (layer | type << 16). WOTS_HASH is 0.
// FORS_TREE_KIND is the plain type 3: `adrs` shifts it.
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

/// Appends the eight base-16 digits of a little-endian word's four bytes, in byte order.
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

// Gas log row 3 of OZslhdsaBlake2s, adapted: the chain loop carries boxes. A loop is a recursive
// function: each step copies every value it uses. This loop carries PK.seed and the first four
// address words in one box, the hash word, and the boxed BLAKE2s state. New here: the boxed IV is
// made once per chain, not at each step.
// Safe: each F gets the block of `f_hash`, with the chain's address and the step as word 4, the
// same length (64) and the same initial state.

/// What every F step of one WOTS chain shares: PK.seed and address words 0 to 3.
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

/// One F step of a WOTS chain. `hash_word` is the step, and the first four words of `state` are
/// the input node. Returns the BLAKE2s state of the output.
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

// Gas log row 5 of OZslhdsaBlake2s, kept: each signature felt is decoded where it is used, with
// `next_node`, instead of into an array of 491 nodes that every step reads again.
// Safe: the length checks stay first; each of the 491 felts is read exactly once, in the order of
// the layout (R, FORS tree by tree, then layer by layer), and must be below 2^128, else `None`.

/// Reads the next signature felt as a node. `None` if the span is empty or the felt is not below
/// 2^128.
#[inline(always)]
fn next_node(ref signature: Span<felt252>) -> Option<Node> {
    let value: u128 = (*signature.pop_front()?).try_into()?;
    Some(split_u128(value))
}

// Gas log row 13 of OZslhdsaBlake2s, adapted: the chain loop walks a list of hash words instead of
// adding to a counter with an overflow check. The words are now the steps themselves, 0 to 14 (the
// address is no longer byte-swapped).
// Safe: the words walked are start, ..., 14, in order; the digit 15 gives an empty slice, so no F.

/// The hash words of a WOTS chain step: j for j = 0 to 14.
fn hash_words() -> Span<u32> {
    array![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14].span()
}

/// Runs one WOTS chain: one F step per hash word of `words`.
#[inline(always)]
fn chain_end(key: Box<ChainKey>, mut words: Span<u32>, node: Node) -> Node {
    let mut state = BoxTrait::new([node.w0, node.w1, node.w2, node.w3, 0, 0, 0, 0]);
    let iv = BoxTrait::new(BLAKE2S_256_IV);
    while let Some(word) = words.pop_front() {
        state = chain_step(key, iv, *word, state);
    }
    digest_node(state)
}

/// Reads the next signature node and the next digit, and returns the end of their chain: the
/// steps from the digit to 14. `a` is the WOTS address of the leaf (word 3 holds the key pair);
/// `chain_word` is the chain index i << 16.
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

// Gas log row 10 of OZslhdsaBlake2s, adapted: T_35 is computed as the chain ends come: each block
// of the WOTS public-key hash is compressed as soon as its chain ends are known, without the array
// of 35 ends and without `t_hash`'s loops.
// Safe: the same 10 blocks as `t_hash` (the framing, PK.seed, the WOTS_PK address and end 0; then
// four ends per block; then ends 33 and 34 and 8 zero words), with the same byte counts: 64, 128,
// ..., 576 for the compressions, 48 + 35 * 16 = 608 for the final block.
fn wots_pk_from_sig(
    ref signature: Span<felt252>, message: Node, pk_seed: Node, a: Adrs,
) -> Option<Node> {
    let mut digits = wots_digits(message).span();
    let words = hash_words();
    // Block 0: the framing, PK.seed, the address of the WOTS public key, then the end of chain 0.
    let e0 = next_chain_end(ref signature, ref digits, words, pk_seed, a, 0)?;
    let block = [
        TAG_LEN, TAG_PREFIX, T_TAG, pk_seed.w0, pk_seed.w1, pk_seed.w2, pk_seed.w3,
        a.w0 + WOTS_PK_KIND, a.w1, a.w2, a.w3, 0, e0.w0, e0.w1, e0.w2, e0.w3,
    ];
    let mut state = blake2s_compress(BoxTrait::new(BLAKE2S_256_IV), 64, BoxTrait::new(block));
    // Blocks 1 to 8: the ends of chains 1 to 32, four per block.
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
    // Block 9: the ends of chains 33 and 34, then 8 zero words.
    let e33 = next_chain_end(ref signature, ref digits, words, pk_seed, a, 0x210000)?;
    let e34 = next_chain_end(ref signature, ref digits, words, pk_seed, a, 0x220000)?;
    let block = [
        e33.w0, e33.w1, e33.w2, e33.w3, e34.w0, e34.w1, e34.w2, e34.w3, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    Some(digest_node(blake2s_finalize(state, 608, BoxTrait::new(block))))
}

// Gas log row 8 of OZslhdsaBlake2s, kept: the levels of the authentication paths are unrolled: 9
// calls of `climb` per XMSS tree, 12 per FORS tree, instead of loops.
// Safe: each call does what one loop iteration would: the same node read, the same parity, the
// same address (word 3 = base key pair | (h + 1) << 16, word 4 = the parent index), the same
// left-right order.

/// One level of an authentication path: hashes `node` with the next signature node, in the order
/// that the parity of `node_index` gives. `height_word` is address word 3 of the parent. Returns
/// the parent node and its index.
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

/// Reads one layer of the hypertree signature: 35 WOTS values, then 9 authentication nodes. `a`
/// is the layer's address: word 0 the layer, words 1 and 2 the tree, words 3 and 4 zero.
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

/// Reads the FORS signature: for each of the 14 trees, its secret value, then 12 authentication
/// nodes. `a` is the FORS tree address: word 0 the type, words 1 and 2 the tree, word 3 the
/// hypertree leaf (the key pair).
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

/// Reads the 7 layers of the hypertree signature, 44 felts each, in order.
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

/// Computes, from an SLH-BLAKE2s-128s signature over `M = 0x00 || 29 ||
/// 'STARKNET/ACCOUNT-SIGNATURE/v0' || message_hash` (32 big-endian bytes), the FORS public key and
/// the hypertree root, each as the 16-byte value of one felt.
///
/// `public_key` is `PK.seed || PK.root` (2 felts), and `signature` is the 491-element signature
/// (`R || SIG_FORS || SIG_HT`), each felt holding one 16-byte element in little-endian byte order.
/// Returns `None` for a wrong length or a value outside `u128`. The signature is valid when the
/// root equals `PK.root`.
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

/// SLH-BLAKE2s-128s verification for `SlhDsaAccountComponent`. It does not refuse the zero key,
/// which the account refuses with `is_valid_public_key`.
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

#[cfg(test)]
mod tests {
    use crate::hash_cases::{
        case_adrs, case_f, case_h, case_h_msg, case_pk_seed, case_t14, case_t35,
    };
    use super::{Adrs, Node, adrs, f_hash, h_hash, h_msg, node_to_u128, split_u128, t_hash};

    fn case_address() -> Adrs {
        let (layer, tree, kind, keypair, chain_or_height, hash_or_index) = case_adrs();
        adrs(layer, tree, kind, keypair, chain_or_height, hash_or_index)
    }

    fn nodes(values: Array<u128>) -> Array<Node> {
        let mut result = array![];
        for value in values {
            result.append(split_u128(value));
        }
        result
    }

    #[test]
    fn test_f_matches_reference() {
        let (value, expected) = case_f();
        let out = f_hash(split_u128(case_pk_seed()), case_address(), split_u128(value));
        assert_eq!(node_to_u128(out), expected);
    }

    #[test]
    fn test_h_matches_reference() {
        let (left, right, expected) = case_h();
        let out = h_hash(
            split_u128(case_pk_seed()), case_address(), split_u128(left), split_u128(right),
        );
        assert_eq!(node_to_u128(out), expected);
    }

    #[test]
    fn test_t35_matches_reference() {
        let (values, expected) = case_t35();
        assert_eq!(values.len(), 35);
        let out = t_hash(split_u128(case_pk_seed()), case_address(), nodes(values).span());
        assert_eq!(node_to_u128(out), expected);
    }

    #[test]
    fn test_t14_matches_reference() {
        let (values, expected) = case_t14();
        assert_eq!(values.len(), 14);
        let out = t_hash(split_u128(case_pk_seed()), case_address(), nodes(values).span());
        assert_eq!(node_to_u128(out), expected);
    }

    #[test]
    fn test_h_msg_matches_reference() {
        let (message_hash, randomizer, pk_seed, pk_root, expected) = case_h_msg();
        let out = h_msg(
            message_hash, split_u128(randomizer), split_u128(pk_seed), split_u128(pk_root),
        );
        assert_eq!(out.span().slice(0, 30), expected.span());
    }
}
