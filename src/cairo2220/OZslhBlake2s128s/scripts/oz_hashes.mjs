// The OpenZeppelin hashes that the accounts of this package sign: the acceptance of a key change,
// and the SNIP-9 V2 outside execution of OZ's tests. Same formulas as the generator of the
// OZfalcon512Poseidon package.

import { CairoBytes31, constants, hash, outsideExecution, typedData } from 'starknet';

/** A short string as a felt, as Cairo reads 'BENCH_MSG'. */
export function text(value) {
  return CairoBytes31.fromText(value).toBigInt();
}

/** The Poseidon hash of `values`, as Cairo's poseidon_hash_span computes it. */
export function poseidon(values) {
  return BigInt(hash.computePoseidonHashOnElements(values));
}

/**
 * OZ's acceptance hash of a key change:
 * Poseidon('StarkNet Message', 'accept_ownership', account address, guid of the current key).
 */
export function acceptHashFromGuid(address, currentKeyGuid) {
  return poseidon([text('StarkNet Message'), text('accept_ownership'), address, currentKeyGuid]);
}

/** The same hash, from the current key: its guid is the Poseidon hash of its felts. */
export function acceptHash(address, currentKey) {
  return acceptHashFromGuid(address, poseidon(currentKey));
}

/**
 * The SNIP-9 V2 hash at `address` with the parameters of OZ's tests: chain SN_SEPOLIA, caller
 * ANY_CALLER, nonce 5, execute_after 10, execute_before 20, no calls.
 */
export function outsideExecutionHash(address) {
  const outsideTypedData = outsideExecution.getTypedData(
    constants.StarknetChainId.SN_SEPOLIA,
    { caller: constants.OutsideExecutionCallerAny, execute_after: 10, execute_before: 20 },
    5,
    [],
    '2'
  );
  return BigInt(typedData.getMessageHash(outsideTypedData, address));
}
