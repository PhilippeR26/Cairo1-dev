// See THIRD_PARTY_NOTICES.md.
// NOT AUDITED.
//! SLH-DSA-BLAKE2s-128s verification. NON-STANDARD: FIPS 205's 128s set with every hash made from
//! BLAKE2s-256. Each 16-byte value is one felt below 2^128, its bytes in little-endian order.

use core::blake::{blake2s_compress, blake2s_finalize};
use core::integer::u128_byte_reverse;
use corelib_imports::bounded_int::{BoundedInt, DivRemHelper, UnitInt, bounded_int_div_rem, upcast};
use crate::signature_verifier::{SlhDsaSignatureVerifier, is_valid_slh_dsa_public_key};

pub const PUBKEY_FELTS: u32 = 2;
pub const SIG_FELTS: u32 = 491;

const FORS_TREES: u32 = 14;
const FORS_TREE_SIZE: u32 = 4096;
const HT_LAYERS: u32 = 7;
const TREE_MASK: u64 = 0x3fffffffffffff;
const LEAF_MASK: u32 = 0x1ff;

// Address types, in the high byte of their little-endian word.
const WOTS_HASH_WORD: u32 = 0x00000000;
const WOTS_PK_WORD: u32 = 0x01000000;
const TREE_WORD: u32 = 0x02000000;
const FORS_TREE_WORD: u32 = 0x03000000;
const FORS_ROOTS_WORD: u32 = 0x04000000;

/// BLAKE2s-256 IV with parameter word 0 folded in (digest 32 bytes, no key).
const BLAKE2S_256_IV: [u32; 8] = [
    0x6b08e647, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

#[derive(Copy, Drop)]
struct Node {
    w0: u32,
    w1: u32,
    w2: u32,
    w3: u32,
}

/// The 32-byte address as little-endian words. Word 1 is always zero for 128s: not stored.
#[derive(Copy, Drop)]
struct Adrs {
    layer: u32,
    tree_hi: u32,
    tree_lo: u32,
    kind: u32,
    key_pair: u32,
    chain_or_height: u32,
    hash_or_index: u32,
}

/// Byte-swaps a value below 2^16 into the little-endian word of its big-endian bytes.
#[inline(always)]
fn swap16(value: u32, two8: NonZero<u32>) -> u32 {
    let (hi, lo) = DivRem::div_rem(value, two8);
    lo * 0x1000000 + hi * 0x10000
}

fn swap32(value: u32, two8: NonZero<u32>) -> u32 {
    let (rest, b3) = DivRem::div_rem(value, two8);
    let (rest, b2) = DivRem::div_rem(rest, two8);
    let (b0, b1) = DivRem::div_rem(rest, two8);
    b3 * 0x1000000 + b2 * 0x10000 + b1 * 0x100 + b0
}

fn layer_address(layer: u32, tree: u64, two8: NonZero<u32>) -> Adrs {
    let two32: NonZero<u64> = 0x100000000_u64.try_into().unwrap();
    let (hi, lo) = DivRem::div_rem(tree, two32);
    Adrs {
        layer: layer * 0x1000000,
        tree_hi: swap32(hi.try_into().unwrap(), two8),
        tree_lo: swap32(lo.try_into().unwrap(), two8),
        kind: 0,
        key_pair: 0,
        chain_or_height: 0,
        hash_or_index: 0,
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

/// The state after the block `PK.seed || 0^48`, shared by every F, H and T_l.
fn compute_prefix_state(pk_seed: Node) -> Box<[u32; 8]> {
    let block = [
        pk_seed.w0, pk_seed.w1, pk_seed.w2, pk_seed.w3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    blake2s_compress(BoxTrait::new(BLAKE2S_256_IV), 64, BoxTrait::new(block))
}

#[inline(always)]
fn f_hash(prefix: Box<[u32; 8]>, a: Adrs, value: Node) -> Node {
    let block = [
        a.layer, 0, a.tree_hi, a.tree_lo, a.kind, a.key_pair, a.chain_or_height, a.hash_or_index,
        value.w0, value.w1, value.w2, value.w3, 0, 0, 0, 0,
    ];
    digest_node(blake2s_finalize(prefix, 112, BoxTrait::new(block)))
}

#[inline(always)]
fn h_hash(prefix: Box<[u32; 8]>, a: Adrs, left: Node, right: Node) -> Node {
    let block = [
        a.layer, 0, a.tree_hi, a.tree_lo, a.kind, a.key_pair, a.chain_or_height, a.hash_or_index,
        left.w0, left.w1, left.w2, left.w3, right.w0, right.w1, right.w2, right.w3,
    ];
    digest_node(blake2s_finalize(prefix, 128, BoxTrait::new(block)))
}

fn t_hash(prefix: Box<[u32; 8]>, a: Adrs, mut values: Span<Node>) -> Node {
    let total_bytes = 64 + 32 + values.len() * 16;
    let mut words = array![
        a.layer, 0, a.tree_hi, a.tree_lo, a.kind, a.key_pair, a.chain_or_height, a.hash_or_index,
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
    let mut state = prefix;
    let mut count = 64;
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

type Half = BoundedInt<0, 0xffff>;
type Byte = BoundedInt<0, 0xff>;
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

/// Returns the low and high 16-bit halves of a word.
#[inline(always)]
fn halves(word: u32) -> (u32, u32) {
    let (high, low) = bounded_int_div_rem(word, NZ_TWO16);
    (upcast(low), upcast(high))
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

/// `H_msg` = MGF1-BLAKE2s-256(R || PK.seed || BLAKE2s(R || PK.seed || PK.root || M'), 30), with
/// `M' = 0x00 || 0x00 || M`. Returns 32 bytes, one per `u32`: the digest is the first 30.
fn h_msg(message_hash: felt252, randomizer: Node, pk_seed: Node, pk_root: Node) -> Array<u32> {
    let message: u256 = message_hash.into();
    // The two zero bytes of M' shift the message words by one half-word.
    let high = split_u128(u128_byte_reverse(message.high));
    let low = split_u128(u128_byte_reverse(message.low));
    let (l0, l1) = halves(high.w0);
    let (l2, l3) = halves(high.w1);
    let (l4, l5) = halves(high.w2);
    let (l6, l7) = halves(high.w3);
    let (h0, h1) = halves(low.w0);
    let (h2, h3) = halves(low.w1);
    let (h4, h5) = halves(low.w2);
    let (h6, h7) = halves(low.w3);
    let first = [
        randomizer.w0, randomizer.w1, randomizer.w2, randomizer.w3, pk_seed.w0, pk_seed.w1,
        pk_seed.w2, pk_seed.w3, pk_root.w0, pk_root.w1, pk_root.w2, pk_root.w3, l0 * 0x10000,
        l1 + l2 * 0x10000, l3 + l4 * 0x10000, l5 + l6 * 0x10000,
    ];
    let second = [
        l7 + h0 * 0x10000, h1 + h2 * 0x10000, h3 + h4 * 0x10000, h5 + h6 * 0x10000, h7, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0,
    ];
    let state = blake2s_compress(BoxTrait::new(BLAKE2S_256_IV), 64, BoxTrait::new(first));
    let inner = blake2s_finalize(state, 82, BoxTrait::new(second)).unbox();

    let [i0, i1, i2, i3, i4, i5, i6, i7] = inner;
    let first = [
        randomizer.w0, randomizer.w1, randomizer.w2, randomizer.w3, pk_seed.w0, pk_seed.w1,
        pk_seed.w2, pk_seed.w3, i0, i1, i2, i3, i4, i5, i6, i7,
    ];
    let state = blake2s_compress(BoxTrait::new(BLAKE2S_256_IV), 64, BoxTrait::new(first));
    // MGF1 counter 0; one output block covers the 30-byte digest.
    let second = [0_u32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let [d0, d1, d2, d3, d4, d5, d6, d7] = blake2s_finalize(state, 68, BoxTrait::new(second))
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

/// Appends the eight base-16 digits of a little-endian word, in byte order.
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

/// One F step of a WOTS chain: the input node is the first four words of `state`.
#[inline(always)]
fn chain_step(
    prefix: Box<[u32; 8]>, a: Box<Adrs>, hash_word: u32, state: Box<[u32; 8]>,
) -> Box<[u32; 8]> {
    let a = a.unbox();
    let [v0, v1, v2, v3, _, _, _, _] = state.unbox();
    let block = [
        a.layer, 0, a.tree_hi, a.tree_lo, a.kind, a.key_pair, a.chain_or_height, hash_word, v0, v1,
        v2, v3, 0, 0, 0, 0,
    ];
    blake2s_finalize(prefix, 112, BoxTrait::new(block))
}

/// Reads the next signature felt. `None` if there is none or it is not below 2^128.
#[inline(always)]
fn next_node(ref signature: Span<felt252>) -> Option<Node> {
    let value: u128 = (*signature.pop_front()?).try_into()?;
    Some(split_u128(value))
}

/// The hash words j * 2^24 for j = 0 to 14.
fn hash_words() -> Span<u32> {
    array![
        0, 0x01000000, 0x02000000, 0x03000000, 0x04000000, 0x05000000, 0x06000000, 0x07000000,
        0x08000000, 0x09000000, 0x0a000000, 0x0b000000, 0x0c000000, 0x0d000000, 0x0e000000,
    ]
        .span()
}

#[inline(always)]
fn chain_end(prefix: Box<[u32; 8]>, address: Box<Adrs>, mut words: Span<u32>, node: Node) -> Node {
    let mut state = BoxTrait::new([node.w0, node.w1, node.w2, node.w3, 0, 0, 0, 0]);
    while let Some(word) = words.pop_front() {
        state = chain_step(prefix, address, *word, state);
    }
    digest_node(state)
}

/// Reads the next node and digit; returns the end of the chain, from the digit to step 14.
#[inline(always)]
fn next_chain_end(
    ref signature: Span<felt252>,
    ref digits: Span<u32>,
    hash_words: Span<u32>,
    prefix: Box<[u32; 8]>,
    mut a: Adrs,
    chain_word: u32,
) -> Option<Node> {
    let node = next_node(ref signature)?;
    let start = *digits.pop_front()?;
    a.chain_or_height = chain_word;
    let words = hash_words.slice(start, 15 - start);
    Some(chain_end(prefix, BoxTrait::new(a), words, node))
}

/// T_35 over the 35 chain ends, each block compressed as soon as its ends are known.
fn wots_pk_from_sig(
    ref signature: Span<felt252>, message: Node, prefix: Box<[u32; 8]>, a: Adrs,
) -> Option<Node> {
    let mut digits = wots_digits(message).span();
    let words = hash_words();
    // Block 0: the address, then chains 0 and 1.
    let e0 = next_chain_end(ref signature, ref digits, words, prefix, a, 0)?;
    let e1 = next_chain_end(ref signature, ref digits, words, prefix, a, 0x01000000)?;
    let block = [
        a.layer, 0, a.tree_hi, a.tree_lo, WOTS_PK_WORD, a.key_pair, 0, 0, e0.w0, e0.w1, e0.w2,
        e0.w3, e1.w0, e1.w1, e1.w2, e1.w3,
    ];
    let mut state = blake2s_compress(prefix, 128, BoxTrait::new(block));
    // Blocks 1 to 8: chains 2 to 33, four per block.
    let mut chain_word = 0x02000000;
    let mut count = 192;
    while count != 704 {
        let e0 = next_chain_end(ref signature, ref digits, words, prefix, a, chain_word)?;
        let e1 = next_chain_end(
            ref signature, ref digits, words, prefix, a, chain_word + 0x01000000,
        )?;
        let e2 = next_chain_end(
            ref signature, ref digits, words, prefix, a, chain_word + 0x02000000,
        )?;
        let e3 = next_chain_end(
            ref signature, ref digits, words, prefix, a, chain_word + 0x03000000,
        )?;
        let block = [
            e0.w0, e0.w1, e0.w2, e0.w3, e1.w0, e1.w1, e1.w2, e1.w3, e2.w0, e2.w1, e2.w2, e2.w3,
            e3.w0, e3.w1, e3.w2, e3.w3,
        ];
        state = blake2s_compress(state, count, BoxTrait::new(block));
        chain_word += 0x04000000;
        count += 64;
    }
    // Block 9: chain 34, then zero padding.
    let e34 = next_chain_end(ref signature, ref digits, words, prefix, a, 0x22000000)?;
    let block = [e34.w0, e34.w1, e34.w2, e34.w3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    Some(digest_node(blake2s_finalize(state, 656, BoxTrait::new(block))))
}

/// One level of an authentication path. Returns the parent node and its index.
#[inline(always)]
fn climb(
    ref signature: Span<felt252>,
    prefix: Box<[u32; 8]>,
    mut a: Adrs,
    height_word: u32,
    node: Node,
    node_index: u32,
    two: NonZero<u32>,
    two8: NonZero<u32>,
) -> Option<(Node, u32)> {
    let auth = next_node(ref signature)?;
    let (parent_index, is_right) = DivRem::div_rem(node_index, two);
    a.chain_or_height = height_word;
    a.hash_or_index = swap16(parent_index, two8);
    let parent = if is_right == 0 {
        h_hash(prefix, a, node, auth)
    } else {
        h_hash(prefix, a, auth, node)
    };
    Some((parent, parent_index))
}

/// One hypertree layer: 35 WOTS values, then 9 authentication nodes.
fn xmss_pk_from_sig(
    leaf_index: u32,
    ref signature: Span<felt252>,
    message: Node,
    prefix: Box<[u32; 8]>,
    mut a: Adrs,
) -> Option<Node> {
    let two8: NonZero<u32> = 0x100_u32.try_into().unwrap();
    a.kind = WOTS_HASH_WORD;
    a.key_pair = swap16(leaf_index, two8);
    let node = wots_pk_from_sig(ref signature, message, prefix, a)?;

    a.kind = TREE_WORD;
    a.key_pair = 0;
    let two: NonZero<u32> = 2_u32.try_into().unwrap();
    let (node, index) = climb(ref signature, prefix, a, 0x01000000, node, leaf_index, two, two8)?;
    let (node, index) = climb(ref signature, prefix, a, 0x02000000, node, index, two, two8)?;
    let (node, index) = climb(ref signature, prefix, a, 0x03000000, node, index, two, two8)?;
    let (node, index) = climb(ref signature, prefix, a, 0x04000000, node, index, two, two8)?;
    let (node, index) = climb(ref signature, prefix, a, 0x05000000, node, index, two, two8)?;
    let (node, index) = climb(ref signature, prefix, a, 0x06000000, node, index, two, two8)?;
    let (node, index) = climb(ref signature, prefix, a, 0x07000000, node, index, two, two8)?;
    let (node, index) = climb(ref signature, prefix, a, 0x08000000, node, index, two, two8)?;
    let (node, _) = climb(ref signature, prefix, a, 0x09000000, node, index, two, two8)?;
    Some(node)
}

/// The FORS signature: per tree, its secret value, then 12 authentication nodes.
fn fors_pk_from_sig(
    ref signature: Span<felt252>, md: Span<u32>, prefix: Box<[u32; 8]>, mut a: Adrs,
) -> Option<Node> {
    let indices = fors_indices(md);
    let mut roots = array![];
    let two: NonZero<u32> = 2_u32.try_into().unwrap();
    let two8: NonZero<u32> = 0x100_u32.try_into().unwrap();
    let mut i = 0;
    while i != FORS_TREES {
        let leaf = *indices.at(i);
        let index = i * FORS_TREE_SIZE + leaf;
        a.chain_or_height = 0;
        a.hash_or_index = swap16(index, two8);
        let node = f_hash(prefix, a, next_node(ref signature)?);
        let (node, index) = climb(ref signature, prefix, a, 0x01000000, node, index, two, two8)?;
        let (node, index) = climb(ref signature, prefix, a, 0x02000000, node, index, two, two8)?;
        let (node, index) = climb(ref signature, prefix, a, 0x03000000, node, index, two, two8)?;
        let (node, index) = climb(ref signature, prefix, a, 0x04000000, node, index, two, two8)?;
        let (node, index) = climb(ref signature, prefix, a, 0x05000000, node, index, two, two8)?;
        let (node, index) = climb(ref signature, prefix, a, 0x06000000, node, index, two, two8)?;
        let (node, index) = climb(ref signature, prefix, a, 0x07000000, node, index, two, two8)?;
        let (node, index) = climb(ref signature, prefix, a, 0x08000000, node, index, two, two8)?;
        let (node, index) = climb(ref signature, prefix, a, 0x09000000, node, index, two, two8)?;
        let (node, index) = climb(ref signature, prefix, a, 0x0a000000, node, index, two, two8)?;
        let (node, index) = climb(ref signature, prefix, a, 0x0b000000, node, index, two, two8)?;
        let (node, _) = climb(ref signature, prefix, a, 0x0c000000, node, index, two, two8)?;
        roots.append(node);
        i += 1;
    }
    a.kind = FORS_ROOTS_WORD;
    a.chain_or_height = 0;
    a.hash_or_index = 0;
    Some(t_hash(prefix, a, roots.span()))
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
    prefix: Box<[u32; 8]>,
    mut tree_index: u64,
    mut leaf_index: u32,
) -> Option<Node> {
    let two8: NonZero<u32> = 0x100_u32.try_into().unwrap();
    let mut node = xmss_pk_from_sig(
        leaf_index, ref signature, message, prefix, layer_address(0, tree_index, two8),
    )?;
    let mut layer = 1;
    while layer != HT_LAYERS {
        leaf_index = (tree_index % 512).try_into().unwrap();
        tree_index /= 512;
        node =
            xmss_pk_from_sig(
                leaf_index, ref signature, node, prefix, layer_address(layer, tree_index, two8),
            )?;
        layer += 1;
    }
    Some(node)
}

fn node_to_u128(node: Node) -> u128 {
    node.w0.into()
        + node.w1.into() * 0x100000000
        + node.w2.into() * 0x10000000000000000
        + node.w3.into() * 0x1000000000000000000000000
}

/// Returns the FORS public key and the hypertree root, or `None` for a wrong length or a felt
/// ≥ 2^128. The signature (`R || SIG_FORS || SIG_HT`) is valid when the root equals `PK.root`.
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
    let prefix = compute_prefix_state(pk_seed);
    let tree_index = read_be_u64(digest.span().slice(21, 7)) & TREE_MASK;
    let leaf_index = read_be_u32(digest.span().slice(28, 2)) & LEAF_MASK;

    let two8: NonZero<u32> = 0x100_u32.try_into().unwrap();
    let mut a = layer_address(0, tree_index, two8);
    a.kind = FORS_TREE_WORD;
    a.key_pair = swap16(leaf_index, two8);
    let fors_pk = fors_pk_from_sig(ref signature, digest.span().slice(0, 21), prefix, a)?;
    let root = hypertree_root(ref signature, fors_pk, prefix, tree_index, leaf_index)?;
    Some((node_to_u128(fors_pk), node_to_u128(root)))
}

/// Does not refuse the zero key: the account does, with `is_valid_public_key`.
pub impl SlhDsaBlake2sVerifier of SlhDsaSignatureVerifier {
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
