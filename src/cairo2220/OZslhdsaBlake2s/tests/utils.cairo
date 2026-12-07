// Helpers of the tests: the bounds of a 16-byte felt, edits of felt arrays, and the deployment of
// the account classes. The edit and deployment helpers come from the OZfalcon512Poseidon package
// (tests/utils.cairo); only their comments change.

use openzeppelin_interfaces::accounts::FeltArrayAccountABIDispatcher;
use snforge_std::{ContractClassTrait, DeclareResultTrait, declare};
use starknet::{ClassHash, ContractAddress, SyscallResult, SyscallResultTrait};

pub const TWO_POW_128: felt252 = 0x100000000000000000000000000000000;
/// 2^128 - 1: the largest value of one key or signature felt.
pub const MAX_U128: felt252 = 0xffffffffffffffffffffffffffffffff;

/// Returns a copy of `values`, with `value` at `index`.
pub fn replace_at(values: Span<felt252>, index: u32, value: felt252) -> Array<felt252> {
    let mut result = array![];
    let mut i = 0;
    for item in values {
        if i == index {
            result.append(value);
        } else {
            result.append(*item);
        }
        i += 1;
    }
    result
}

/// Returns a copy of `values`, with `delta` added to the felt at `index`.
pub fn add_at(values: Span<felt252>, index: u32, delta: felt252) -> Array<felt252> {
    replace_at(values, index, *values.at(index) + delta)
}

/// Returns the first `count` felts of `values`.
pub fn first_felts(values: Span<felt252>, count: u32) -> Array<felt252> {
    let mut result = array![];
    for item in values.slice(0, count) {
        result.append(*item);
    }
    result
}

/// Returns a copy of `values`, followed by one zero felt.
pub fn with_extra_zero(values: Span<felt252>) -> Array<felt252> {
    let mut result = first_felts(values, values.len());
    result.append(0);
    result
}

/// Returns `count` zero felts.
pub fn zeros(count: u32) -> Array<felt252> {
    let mut result = array![];
    for _ in 0..count {
        result.append(0);
    }
    result
}

/// Returns a copy of `values`, with the felts at `i` and `j` swapped.
pub fn swap_at(values: Span<felt252>, i: u32, j: u32) -> Array<felt252> {
    let swapped = replace_at(values, i, *values.at(j));
    replace_at(swapped.span(), j, *values.at(i))
}

/// Returns `count` pseudo-random felts, each below 2^128: felt i is the low 128 bits of
/// `poseidon_hash_span([seed, i])`. The same seed always gives the same felts.
pub fn pseudo_random_felts(seed: felt252, count: u32) -> Array<felt252> {
    let mut result = array![];
    for i in 0..count {
        let hash: u256 = core::poseidon::poseidon_hash_span(array![seed, i.into()].span()).into();
        result.append(hash.low.into());
    }
    result
}

/// Returns a copy of `values`, with the lowest bit of the 32-bit word `word` (0 to 3) of the felt
/// at `index` flipped: bit 32 * `word`. That felt must be below 2^128, and stays below 2^128.
pub fn flip_word_bit(values: Span<felt252>, index: u32, word: u32) -> Array<felt252> {
    let bit: u128 = match word {
        0 => 0x1,
        1 => 0x100000000,
        2 => 0x10000000000000000,
        3 => 0x1000000000000000000000000,
        _ => panic!("word must be 0 to 3"),
    };
    let value: u128 = (*values.at(index)).try_into().unwrap();
    replace_at(values, index, (value ^ bit).into())
}

/// Contract name of the account of this package (the optimized verifier).
pub fn account_class() -> ByteArray {
    "SlhDsaBlake2sAccountUpgradeable"
}

/// Contract name of the same account with Bramble's verifier, unchanged.
pub fn reference_class() -> ByteArray {
    "SlhDsaBlake2sReferenceAccountUpgradeable"
}

/// Contract name of OZ's Stark account preset (a one-felt key).
pub fn stark_class() -> ByteArray {
    "AccountUpgradeable"
}

/// Declares the class and returns its hash.
pub fn class_hash(name: ByteArray) -> ClassHash {
    let declared = declare(name).unwrap_syscall();
    *declared.contract_class().class_hash
}

/// Constructor calldata of an SLH-DSA account: the key serialized as `Array<felt252>`. So the
/// length 2 comes first, then the 2 felts.
fn constructor_calldata(public_key: Array<felt252>) -> Array<felt252> {
    let mut calldata = array![];
    public_key.serialize(ref calldata);
    calldata
}

/// Deploys with the calldata as given. It does not unwrap: a test can check a failure.
pub fn try_deploy_raw(
    name: ByteArray, calldata: Array<felt252>,
) -> SyscallResult<(ContractAddress, Span<felt252>)> {
    let declared = declare(name).unwrap_syscall();
    declared.contract_class().deploy(@calldata)
}

/// Deploys an SLH-DSA account with `public_key`. It does not unwrap: a test can check a failure.
pub fn try_deploy(
    name: ByteArray, public_key: Array<felt252>,
) -> SyscallResult<(ContractAddress, Span<felt252>)> {
    try_deploy_raw(name, constructor_calldata(public_key))
}

/// Deploys an SLH-DSA account with `public_key`.
pub fn deploy(name: ByteArray, public_key: Array<felt252>) -> FeltArrayAccountABIDispatcher {
    let (contract_address, _) = try_deploy(name, public_key).unwrap_syscall();
    FeltArrayAccountABIDispatcher { contract_address }
}

/// Deploys at `address`, with the calldata as given. Example: OZ's Stark account, whose
/// constructor takes a one-felt key.
pub fn deploy_raw_at(
    name: ByteArray, address: ContractAddress, calldata: Array<felt252>,
) -> ContractAddress {
    let declared = declare(name).unwrap_syscall();
    let (contract_address, _) = declared
        .contract_class()
        .deploy_at(@calldata, address)
        .unwrap_syscall();
    contract_address
}

/// Deploys an SLH-DSA account with `public_key` at `address`.
pub fn deploy_at(
    name: ByteArray, address: ContractAddress, public_key: Array<felt252>,
) -> FeltArrayAccountABIDispatcher {
    let contract_address = deploy_raw_at(name, address, constructor_calldata(public_key));
    FeltArrayAccountABIDispatcher { contract_address }
}
