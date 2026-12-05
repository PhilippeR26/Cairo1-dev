// Helpers of the tests: the bounds of the packed encoding, edits of felt arrays, and the
// deployment of the account classes.

use openzeppelin_interfaces::accounts::FeltArrayAccountABIDispatcher;
use snforge_std::{ContractClassTrait, DeclareResultTrait, declare};
use starknet::{ClassHash, ContractAddress, SyscallResult, SyscallResultTrait};

// q^9 and q^8, with q = 12289. A 128-bit half of a packed felt holds nine base-q digits, and the
// low half of the last felt holds eight. So a canonical half is below these bounds.
pub const Q9: felt252 = 6392178558614694273495691177456939009;
pub const Q8: felt252 = 520154492522963160020806508052481;
pub const TWO_POW_128: felt252 = 0x100000000000000000000000000000000;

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

/// Contract name of the account of this package (61-felt signatures, Poseidon hash-to-point).
pub fn poseidon_class() -> ByteArray {
    "Falcon512PoseidonAccountUpgradeable"
}

/// Contract name of OZ's hint preset (60-felt signatures, SHAKE-256 hash-to-point).
pub fn oz_hint_class() -> ByteArray {
    "Falcon512ShakeAccountUpgradeable"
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

/// Constructor calldata of a Falcon account: the key serialized as `Array<felt252>`. So the
/// length 29 comes first, then the 29 felts.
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

/// Deploys a Falcon account with `public_key`. It does not unwrap: a test can check a failure.
pub fn try_deploy(
    name: ByteArray, public_key: Array<felt252>,
) -> SyscallResult<(ContractAddress, Span<felt252>)> {
    try_deploy_raw(name, constructor_calldata(public_key))
}

/// Deploys a Falcon account with `public_key`.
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

/// Deploys a Falcon account with `public_key` at `address`.
pub fn deploy_at(
    name: ByteArray, address: ContractAddress, public_key: Array<felt252>,
) -> FeltArrayAccountABIDispatcher {
    let contract_address = deploy_raw_at(name, address, constructor_calldata(public_key));
    FeltArrayAccountABIDispatcher { contract_address }
}
