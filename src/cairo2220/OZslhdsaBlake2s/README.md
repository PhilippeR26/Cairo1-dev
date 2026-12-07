# OZ-style SLH-DSA-BLAKE2s-128s account, gas-optimized (Cairo 2.22)

> **NOT AUDITED.** Experimental code, for test keys only. The signature scheme is Bramble's
> NON-STANDARD SLH-DSA-128s instantiation with BLAKE2s: it is not FIPS 205. Do not use it to hold
> real funds.

## Purpose

A contract whose signature check costs less gas. Nothing more.

`SlhDsaBlake2sAccountUpgradeable` is OpenZeppelin's upgradeable account with the signature check of
Bramble's SLH-DSA-BLAKE2s-128s account, made cheaper. Its verifier gives the same verdict as
Bramble's on every input; it costs 25.7 % less Sierra gas, measured by snforge, on Bramble's main
test signature (see "Gas").

| Feature | Entry points |
|---|---|
| SRC6 transaction validation and execution | `__validate__`, `__execute__`, `is_valid_signature` / `isValidSignature` |
| Declare and deploy-account validation | `__validate_declare__`, `__validate_deploy__(class_hash, contract_address_salt, public_key: Array<felt252>)` |
| Read the public key | `get_public_key` / `getPublicKey` → `Array<felt252>` (2 felts) |
| Change the public key | `set_public_key(new_public_key: Array<felt252>, signature: Span<felt252>)` / `setPublicKey`: self-call only, plus an acceptance signed by the new key |
| SNIP-9 outside execution V2 | `execute_from_outside_v2`, `is_valid_outside_execution_nonce` |
| Class upgrade | `upgrade(new_class_hash)`: self-call only |
| SRC5 introspection | `supports_interface` (SRC5, SRC6, SRC9 V2) |

- Constructor: `constructor(public_key: Array<felt252>)`. Calldata: `2`, then `PK.seed`, `PK.root`.
- Errors: `'SLH-DSA: invalid caller'`, `'SLH-DSA: invalid public key'`,
  `'SLH-DSA: invalid signature'`, `'SLH-DSA: invalid tx version'`, `'SLH-DSA: unauthorized'`.
- Events, as in OZ's component: `OwnerAdded { new_owner_guid }` and
  `OwnerRemoved { removed_owner_guid }`. A guid is `poseidon_hash_span` of the 2 key felts.
- Key storage: `SlhDsaAccount_public_key`, a `Vec<felt252>` of 2 felts.
- Key change acceptance, signed by the new key, unchanged from OZ:
  `Poseidon('StarkNet Message', 'accept_ownership', account_address, poseidon_hash_span(current_key))`.
  For a first migration from a Stark account, the current key is empty (`[]`).

The package also builds `SlhDsaBlake2sReferenceAccountUpgradeable`: the same account with Bramble's
verifier, unchanged. It serves as the reference of the tests and of the gas figures.

## Provenance

| Item | Value |
|---|---|
| OpenZeppelin | OpenZeppelin Contracts for Cairo, tag `v4.1.0-rc.0` (pre-release), commit `37b0ce066755a68ee7af44bccb746d02cb0da8a9`, MIT licence |
| From OpenZeppelin, unmodified | the SRC5, SRC9 and Upgradeable components, `is_tx_version_valid` (git dependencies) |
| Bramble | https://github.com/starknet-innovation/bramble, pull request 1059 (open, draft), branch `docs/pq-slh-blake2s-research`, commit `18fe190ef13b22e287363ffc1c9a18c5cc75e4ef` (2026-11-26), folder `research/pq-accounts/`, MIT licence ("Copyright (c) 2026 OpenZeppelin") |
| Date | 2026-12-05 |

Each copied file starts with a header that gives its origin and its changes. `diff` against the
source shows only those changes.

| File | Source | Changes |
|---|---|---|
| `src/account_component.cairo` | OZ `packages/account/src/falcon_512/account.cairo` | names (component `SlhDsaAccountComponent`, mixin `SlhDsaAccountMixinImpl`, storage `SlhDsaAccount_public_key`, trait `SlhDsaSignatureVerifier`); the five error strings; the import paths of the trait and of `is_tx_version_valid`; doc comments |
| `src/signature_verifier.cairo` | OZ `packages/account/src/falcon_512/verifier.cairo` | the trait renamed `SlhDsaSignatureVerifier`; doc comments; added `is_valid_slh_dsa_public_key` |
| `src/account.cairo` | OZ `packages/presets/src/falcon_512_shake_account.cairo` | module name; the component and its impl names; the verifier `SlhDsaBlake2sVerifier`; doc comments |
| `src/reference_account.cairo` | the same preset | the same, with the verifier `SlhDsaBlake2sReferenceVerifier` |
| `src/reference/bramble.cairo` | Bramble `crates/slh_dsa_blake2s_128s/src/lib.cairo` | the import path of `PqSignatureVerifier`; the line `pub mod root_probe;` |
| `src/reference/bramble/fixtures.cairo` | Bramble `crates/slh_dsa_blake2s_128s/src/fixtures.cairo` | none, apart from the header |
| `src/reference/pq_interface.cairo` | Bramble `crates/bench_interface/src/lib.cairo` | none, apart from the header |
| `src/reference/bramble/root_probe.cairo` | derived from Bramble's `verify` | the same steps; returns the FORS public key and the hypertree root instead of comparing them (test use) |
| `src/verifier.cairo` | Bramble `crates/slh_dsa_blake2s_128s/src/lib.cairo` | optimized: every change is in the gas log below, and in a comment at its place in the code |
| `tests/bramble_worst.cairo` | Bramble `crates/slh_dsa_blake2s_128s/tests/worst.cairo` | the worst fixture as two public functions; its two tests removed |

Written for this package: `src/reference.cairo` (the adapter of Bramble's verifier to the trait),
`src/lib.cairo`, the other test files and the scripts. The scripts `check_sizes.sh`,
`run_devnet.sh` and `devnet_starknetjs.mjs` start as copies of the OZfalcon512Poseidon package's.

## Scheme and encoding

Bramble's own warning: a NON-STANDARD instantiation, not FIPS 205 conformant, with no NIST test data,
not reviewed by a cryptographer, not audited. This package keeps Bramble's scheme and formats
unchanged.

- Parameters: FIPS 205's 128s set, n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, lg w = 4, m = 30.
- Hashes, with BLAKE2s = unkeyed BLAKE2s-256 and the full 32-byte ADRS: `F`, `H`, `T_l` =
  `Trunc_16(BLAKE2s(PK.seed ‖ 0^48 ‖ ADRS ‖ M))`; `H_msg(R, PK.seed, PK.root, M)` =
  `MGF1-BLAKE2s-256(R ‖ PK.seed ‖ BLAKE2s(R ‖ PK.seed ‖ PK.root ‖ M), 30)`.
- Message: the felt252 hash as 32 big-endian bytes, through the pure interface with an empty context:
  `M = 0x00 ‖ 0x00 ‖ hash`.
- **Public key**: 2 felts, `PK.seed` then `PK.root`. The account refuses the all-zero key.
- **Signature**: 491 felts, in this order: `R` (1); FORS (14 trees × 13 felts: the secret value,
  then 12 authentication nodes); hypertree (7 layers × 44 felts: 35 WOTS chain values, then 9
  authentication nodes).
- Each felt holds 16 bytes as a little-endian integer below 2^128.

What both verifiers return. Bramble's column was read in its code at `18fe190`; the other is pinned
by `tests/test_differential.cairo`, `tests/test_reference_verifier.cairo` and
`tests/test_account.cairo`.

| Input | Bramble's verifier | `SlhDsaBlake2sVerifier` |
|---|---|---|
| A valid signature: 491 felts, key of 2 felts | true | true |
| Key length ≠ 2, or signature length ≠ 491 | false | false |
| Any key or signature felt ≥ 2^128 | false | false |
| Anything else that does not verify | false | false |
| A panic | none read in the code (not tested) | none seen: the tests try wrong lengths, felts ≥ 2^128, changed felts and random data |

"false" means what OZ does: `is_valid_signature` returns 0; `__validate__` and `set_public_key` panic
with `'SLH-DSA: invalid signature'`.

## Build & test

Tools used on 2026-12-05:

| Tool | Version | Used by |
|---|---|---|
| Scarb | 2.22.0 (Cairo 2.22.0, Sierra 1.10.0), pinned in `.tool-versions` | build, tests |
| Starknet Foundry (snforge, sncast) | 0.65.0, pinned in `.tool-versions` | tests, `scripts/run_devnet.sh` |
| corelib_imports | 0.1.4, resolved in `Scarb.lock` from the requirement `"0.1.2"` of `Scarb.toml` (as in the OZfalcon512Poseidon package) | the verifier's bounded integers |
| universal-sierra-compiler | 2.12.0 | `scripts/check_sizes.sh` |
| starkli | 0.3.7 | `scripts/run_devnet.sh` |
| jq | 1.6 | shell scripts |
| Node | 26.12.0 | JavaScript scripts |
| starknet.js | 11.10.8, pinned in `scripts/package.json` | JavaScript scripts |
| Python | 3.10.12 | Bramble's signer only |
| starknet-devnet | 0.12.0 | devnet scripts |

asdf resolves `.tool-versions` inside this directory, so run the commands from here:

```bash
scarb --release build                                                   # always the release profile
snforge test --release --max-n-steps 50000000                           # 44 passing, 10 ignored
snforge test --release --max-n-steps 50000000 --include-ignored         # 54 passing, about 20 s
scripts/check_sizes.sh                                                  # sizes against the network limits
```

`scarb run test` runs the second line. Scarb prints 221 `unknown manifest field ... scarb-version`
warnings, all from OZ's manifests. They are harmless.

| File | Tests | Covers |
|---|---|---|
| `tests/test_reference_verifier.cairo` | 5 | Bramble's verifier through the adapter: its three fixtures are valid; other messages, tampered positions, malformed data and the key rule |
| `tests/test_reference_data.cairo` | 3 | the shapes of the generated data; its acceptance hashes against OZ's formula; Bramble's verifier accepts its 14 signatures |
| `tests/test_differential.cairo` | 8 | the optimized verifier against Bramble's: the same verdict on the fixtures, the generated data, tampered and malformed data; the same FORS public key and root on 16 random inputs and on edge values |
| `tests/test_exhaustive.cairo` | 10, ignored by default | every 32-bit word of the 491 signature felts and of the key matters: flipping one bit makes the verifier refuse |
| `tests/test_gas.cairo` | 2 | gas of both verifiers on Bramble's main and worst fixtures; the optimized one costs less and stays within its budget |
| `tests/test_account.cairo` | 12 | deployment and interfaces; the key checks; `is_valid_signature` gives `VALIDATED`, or 0 without panic; validation gas of both classes; `__validate__` panics on a bad signature |
| `tests/test_key_change.cairo` | 14 | `set_public_key` (rotation, events, refusals); `upgrade` (refusals, to the reference class and back); migration from OZ's Stark account; SNIP-9 V2 (execution, replay, empty signature) |

### Reference data

`tests/reference_data.cairo` and `scripts/reference_data.json` are generated by
`scripts/make_reference_data.mjs` (starknet.js 11.10.8, 2026-12-07). Two fresh keys, A and B, are made
and used by Bramble's signer, unmodified, run with `python3 -I`. Its key files live in a fresh
temporary folder, deleted at the end, error or not. Before it makes a key, the script checks the
SHA-256 of the signer's two files, and its hash formulas against OZ's test values. The keys are
fresh: a new run changes both files, and the tests still pass.

Get Bramble's signer with a throwaway clone (checked on 2026-12-05):

```bash
git clone https://github.com/starknet-innovation/bramble.git <dir>
git -C <dir> fetch origin pull/1059/head
git -C <dir> checkout 18fe190ef13b22e287363ffc1c9a18c5cc75e4ef
sha256sum <dir>/research/pq-accounts/signer/slh_signer.py <dir>/research/pq-accounts/scripts/slh_dsa_ref.py
```

| File | SHA-256 |
|---|---|
| `signer/slh_signer.py` | `c2148bb5f7821957908dfa37de23f4c5153f62720f4dd83b3e58bb54b3a410c8` |
| `scripts/slh_dsa_ref.py` | `b0284f25d0b3606ec4d55ad945fb04f2f97c650d1ed0b3e4bacd7bbb301ec8b6` |

```bash
(cd scripts && npm ci)                                   # once: starknet.js 11.10.8
node scripts/make_reference_data.mjs <dir>/research/pq-accounts
```

One signature takes a few seconds: the run makes 2 keys and 14 signatures.

## Classes

Built by `scarb --release build` (Scarb 2.22.0, Cairo 2.22.0, Sierra 1.10.0) into `target/release/`:

| Item | `SlhDsaBlake2sAccountUpgradeable` | `SlhDsaBlake2sReferenceAccountUpgradeable` |
|---|---|---|
| Sierra | `oz_slh_dsa_blake2s_SlhDsaBlake2sAccountUpgradeable.contract_class.json` | git-ignored |
| CASM | `oz_slh_dsa_blake2s_SlhDsaBlake2sAccountUpgradeable.compiled_contract_class.json` | git-ignored |
| Class hash | `0x07447ab103ca93652ba42729ff22f60f68784a7b57ac4383b71be5a159b3bd9` (`starkli class-hash` of the Sierra; the devnet declared the same) | `0x7455f660cd020d78c261c90a4bda38decf99757191d58f00cfbbf5bfb6969a4` |
| Compiled class hash accepted by starknet-devnet 0.12.0 (BLAKE2s) | `0x55bc1b837bfabfabb1907aed7ccd2688ecb1eda89ec6cf10fd6999799468359` (sent by sncast 0.65.0 in the declare transaction of `scripts/run_devnet.sh`) | `0x5fda3c828714070256d4b4553491b6ef6cc9fb2ace899740a3fc924a7555b54` |
| Poseidon hash of Scarb's CASM | `0x07ee8346f2c081b5b18c3a3f9bf77d58539120ed995cffb0be6461d499beb6d5` (`starkli class-hash` of the CASM) | — |

The two compiled class hashes differ for the same CASM because they use two hash functions. Use the
BLAKE2s value to declare on starknet-devnet 0.12.0. OZ's Stark preset is built too
(`build-external-contracts`), for the migration test only; its artifacts are git-ignored.

## Sizes

`scripts/check_sizes.sh` lowers each class to CASM with universal-sierra-compiler, measures it, and
exits non-zero on any excess. Output of 2026-12-05:

| Metric | This class | Reference class | Starknet limit |
|---|---|---|---|
| Sierra felts | 12,992 | 7,278 | 81,920 (this class: 16 %) |
| CASM felts | 27,257 | 17,012 | 81,920 (this class: 33 %) |
| Artifact bytes | 704,122 | 379,481 | — |
| Declared class bytes | 704,916 | 380,275 | 4,089,446 (this class: 17 %) |

The optimization trades size for gas: unrolled loops make the class larger (gas log, CASM column).

## Gas

### Gas log

Gas of one signature verification, measured in the release profile with
`core::testing::get_unspent_gas()` before and after the call (`tests/test_gas.cairo`), on Bramble's
main fixture and on its worst sampled signature. Every attempt is logged, kept or dropped. A change
is kept only if the gas goes down on both fixtures; if it makes the code harder to read, only if it
also saves at least 1 % of row 0's main value (291,188).

| # | Change | Main fixture | Worst fixture | Δ main | CASM felts | Harder to read | Decision |
|---|---|---|---|---|---|---|---|
| 0 | Bramble's verifier, unmodified (the reference) | 29,118,832 | 31,382,342 | — | 17,012 | — | baseline |
| 1 | Copy of Bramble's verifier, with fors_pk_and_root | 29,145,402 | 31,408,912 | +26,570 | 17,372 | no | kept: start of the optimization |
| 2 | WOTS chain as straight-line code: one `match` on the start digit, 15 inlined F sequences | 36,130,512 | 36,131,152 | +6,985,110 | — | yes | dropped: a `match` is charged for its most expensive arm, so every chain cost 15 F |
| 3 | WOTS chain loop carries 4 values (boxed address and BLAKE2s state) instead of 13 | 27,571,762 | 29,605,772 | −1,573,640 | 17,345 | no | kept: −5.4 % of row 0 on main, −1,803,140 on worst |
| 4 | Loop over the 35 chains carries a boxed base address and the chain word, rebuilt per chain | 27,624,052 | 29,658,062 | +52,290 | — | no | dropped: unboxing and reboxing per chain costs more than carrying 5 more values |
| 5 | Signature felts decoded where they are used (`next_node`), in layout order, instead of into an array of 491 nodes | 26,157,842 | 28,191,852 | −1,413,920 | 18,731 | no | kept: −4.9 % of row 0 on both fixtures; exhaustive tests 10/10 |
| 6 | `split_u128` with bounded-integer divisions (`corelib_imports`, 0.1.4 in `Scarb.lock`): no range check on the four words | 24,831,772 | 26,865,782 | −1,326,070 | 17,293 | yes | kept: −4.6 % of row 0 on both fixtures (above the 1 % rule); exhaustive tests 10/10 |
| 7 | No `two32` divisor passed through the functions and loops (unused since row 6) | 24,825,872 | 26,859,882 | −5,900 | 17,276 | no | kept: lower on both fixtures, simpler code; exhaustive tests 10/10 |
| 8 | Authentication-path levels unrolled: 9 `climb` calls per XMSS tree, 12 per FORS tree, instead of loops | 23,780,952 | 25,814,962 | −1,044,920 | 24,315 | yes | kept: −3.6 % of row 0 on both fixtures (above the 1 % rule), for 7,039 more CASM felts; exhaustive tests 10/10 |
| 9 | `climb_small`: no `swap16` when the parent index is below 256 (all XMSS levels, FORS levels 8 to 12) | 23,529,412 | 25,563,422 | −251,540 | — | yes | dropped: −0.86 % of row 0, below the 1 % rule for code that is harder to read (a near-copy of `climb` and an index bound to check) |
| 10 | T_35 compressed as the chain ends come: 10 explicit blocks, no array of 35 ends, no `t_hash` loops | 22,469,292 | 24,503,302 | −1,311,660 | 27,116 | yes | kept: −4.5 % of row 0 on both fixtures (above the 1 % rule); exhaustive tests 10/10 |
| 11 | T_14 compressed as the FORS roots come: 4 explicit blocks, one call per tree, no roots array, no `t_hash` | 22,410,162 | 24,443,772 | −59,130 | — | yes | dropped: −0.2 % of row 0, below the 1 % rule for code that is harder to read |
| 12 | `H_msg` without byte loops: message words from `u128_byte_reverse` and 16-bit halves, digest bytes from bounded divisions | 22,094,046 | 24,127,116 | −375,246 | 26,961 | yes | kept: −1.3 % of row 0 (above the 1 % rule); worst −376,186; exhaustive tests 10/10 |
| 13 | WOTS chain loop pops its hash words from a list (a slice per chain) instead of adding 2^24 with an overflow check | 21,648,346 | 23,561,566 | −445,700 | 27,257 | no | kept: −1.5 % of row 0; worst −565,550; exhaustive tests 10/10 |
| 14 | WOTS chain loop takes two hash words per iteration, then a second loop for an odd last step | 21,708,126 | 23,479,746 | +59,780 | — | yes | dropped: main went up (worst −81,820); the pair iteration and the second loop's exit cost what the saved iterations gave |
| 15 | WOTS digits from bounded divisions (word, halves, bytes, base-16 digits) | 21,667,946 | 23,581,166 | +19,600 | — | no | dropped: for small u32 values, the native `DivRem` is as cheap as a bounded division, and the `upcast`s add the rest |
| Final | Rows 3, 5, 6, 7, 8, 10, 12 and 13 kept, against row 0 | 21,648,346 | 23,561,566 | −7,470,486 (−25.7 %) | 27,257 | — | worst −7,820,776 (−24.9 %); final budgets 21,700,000 and 23,600,000; 54 tests passed with the exhaustive ones |

Two measurements guided the work (100 iterations each, in a throwaway copy of this package): a loop
iteration costs about 1,300 gas, against about 6,400 for one BLAKE2s call with its 16-word block;
and a branch costs as much when it is not taken as when it is (Sierra gas charges the most
expensive arm). So the work went to loops and copies, and never to `if`s with unequal arms.

### Validation gas of the classes

**snforge** (`tests/test_account.cairo`, 2026-12-07): `get_unspent_gas()` around the call, dispatcher
included, with key A and `signature_a` over `'BENCH_MSG'`. These values depend on the signature that
the generator drew: the number of hashes follows its digits.

| Entry point | This class | Reference class (Bramble's verifier) |
|---|---|---|
| `__validate__` | 23,263,506 | 30,980,392 (−24.9 %) |
| `__validate_declare__` | 23,260,106 | — |
| `__validate_deploy__` | 23,272,226 | — |
| `__validate__`, Bramble's worst fixture and key | 23,828,706 | — |

The tests assert OZ's rule: at most 80 M, which is 80 % of the 100 M validation limit; and this class
must cost less than the reference class.

**starknet-devnet 0.12.0** (`scripts/devnet_starknetjs.mjs`, starknet.js 11.10.8, 2026-12-05): L2 gas
of the validation, read in the transaction traces. Each run uses fresh keys, so fresh signatures.
This is not a controlled comparison: each class signs another transaction hash (its address
differs), so it verifies another signature, and the number of BLAKE2s calls depends on the digits
of the signature. In snforge, Bramble's two fixtures already differ by 1.9 M for the same verifier
(final row of the gas log: 23,561,566 against 21,648,346).

| Transaction | This class | Reference class |
|---|---|---|
| DEPLOY_ACCOUNT (`__validate_deploy__`) | 87,360,000 | 87,960,000 |
| INVOKE, a STRK transfer (`__validate__`) | 89,760,000 | 87,360,000 |
| INVOKE, `set_public_key` A → B | 92,160,000 | — |
| INVOKE, a STRK transfer signed by B | 87,360,000 | — |
| Fee of the transfer | 0.092350912 STRK | 0.089950912 STRK |

**These devnet values do not show the snforge saving, and this package does not explain why.** They
are about 3 times the snforge values and 3 times the 28.37 M of a Sepolia trace of Bramble's account
(skill notes of 2026-12-04, read, not checked again here); they are multiples of 120,000; and the
reference class, unchanged, gave 85,560,000 for its transfer validation in an earlier run of the same
day (with the first version of this class). A third run, on 2026-12-07 with the same classes, gave
91,560,000 (this class) and 86,160,000 (reference class) for the transfer validation: the values
move by several million between runs. A guess, not checked: this devnet (`--lite-mode`)
charges each BLAKE2s call far more than the 3,334 gas of Starknet 0.14.4's versioned constants, so
the number of hashes, which this package does not change, hides the rest. A trace on a public
network would settle it.

## Libfuncs

`Scarb.toml` sets no `allowed-libfuncs-list`, so Scarb 2.22.0's default list applies. The release
build reports **no libfunc warning**. Its only warnings are 221 `unknown manifest field` warnings, all
from OZ's manifests.

This shows that the classes use no libfunc outside Scarb's default list. It does not prove that a
public network accepts Sierra 1.10.0 or these libfuncs.

## Devnet

Prerequisite: a running `starknet-devnet` (tested with 0.12.0, RPC spec 0.10.2) at
`http://127.0.0.1:5050`. The scripts never start a devnet.

### sncast: `scripts/run_devnet.sh`

The script builds the release artifacts, and imports the first predeployed account as `devnet0`
into `accounts.json` (git-ignored: it holds a private key). Then, for each class, it declares the
class (or recognises "already declared"), checks the declared class hash against `starkli
class-hash`, deploys one account through the UDC with key A of `scripts/reference_data.json`, and
calls `get_public_key` and `is_valid_signature` (491 felts: `VALIDATED`; 492 felts, or msg + 1: 0).

Output of 2026-12-05 for this class (the address changes on every run):

```
==> SlhDsaBlake2sAccountUpgradeable
  OK   declared class hash = release artifact class hash
  class hash:          0x7447ab103ca93652ba42729ff22f60f68784a7b57ac4383b71be5a159b3bd9
  compiled class hash: 0x55bc1b837bfabfabb1907aed7ccd2688ecb1eda89ec6cf10fd6999799468359
  account address:     0x02328176703c96086a9d7383fdc5d89dd87582133341084467a16e930548dcd6
  OK   get_public_key = 0x2 (2), then key A
  OK   is_valid_signature(msg, 491-felt signature) = VALIDATED
  OK   is_valid_signature(msg, 492 felts: the signature, then 0) = 0
  OK   is_valid_signature(msg + 1, same signature) = 0
...
==> All checks passed
```

These accounts cannot send transactions: the secret key of key A was deleted after the generation.

### starknet.js: `scripts/devnet_starknetjs.mjs`

The script makes a fresh key A with Bramble's signer, in a temporary folder deleted at the end. For
each class, it declares the class if needed, mints 100 STRK on the account address, and sends
DEPLOY_ACCOUNT, then a transfer of 1 STRK, both with `{ skipValidate: false }`. With this class, it
then makes a fresh key B, signs B's acceptance, sends `set_public_key`, and a transfer signed by B.
It prints the validation gas read in the traces (see "Gas").

```bash
node scripts/devnet_starknetjs.mjs <dir>/research/pq-accounts
```

The signer, `SlhDsaSigner` in `scripts/slh_signer.mjs`, subclasses starknet.js's `Signer` and
overrides `signRaw`: starknet.js 11.10.8 computes each transaction hash, and Bramble's signer signs
it. Each transaction is signed twice (fee estimate, then sending); on 2026-12-05 the run took about
80 s and every transaction succeeded. starknet.js also prints
`WARN: Insufficient transaction data ... with tips`: its tip estimate on a quiet devnet.

## Caveats

- **Not audited**: see the top of this file.
- **Non-standard scheme**: Bramble's BLAKE2s instantiation of SLH-DSA-128s is not FIPS 205.
- The Python signer is Bramble's research spike. The keys of the reference data and of the devnet
  script are test material, deleted after use.
- OZ v4.1.0-rc.0 is a pre-release: its formats may still change before 4.1.0.
- An upgrade to a class with another key storage, then back to this class, revives the key that
  `SlhDsaAccount_public_key` still holds.
- Only starknet-devnet 0.12.0 was tried. Whether a public network accepts Sierra 1.10.0 and these
  libfuncs is not checked.
- The snforge gas figures are measurements on Bramble's two fixtures and on the reference data of
  this package; the devnet figures are not understood (see "Gas").

## Layout

```
Scarb.toml                            dependencies (OZ by tag, corelib_imports), external contracts
Scarb.lock                            pins OZ 37b0ce0 and corelib_imports 0.1.4 (tracked on purpose)
.tool-versions                        scarb 2.22.0, starknet-foundry 0.65.0
snfoundry.toml                        sncast profile for the local devnet
THIRD_PARTY_NOTICES.md                OZ's and Bramble's licences, and the files that come from them
src/lib.cairo                         module list
src/signature_verifier.cairo          the trait SlhDsaSignatureVerifier and the key rule
src/account_component.cairo           SlhDsaAccountComponent: OZ's component, renamed
src/account.cairo                     SlhDsaBlake2sAccountUpgradeable: the deliverable
src/verifier.cairo                    SlhDsaBlake2sVerifier: the optimized verifier
src/reference_account.cairo           SlhDsaBlake2sReferenceAccountUpgradeable: Bramble's verifier
src/reference.cairo                   SlhDsaBlake2sReferenceVerifier: adapter of Bramble's verifier
src/reference/bramble.cairo           Bramble's verifier, unchanged
src/reference/bramble/fixtures.cairo  Bramble's two fixtures
src/reference/bramble/root_probe.cairo  Bramble's steps, returning the root (test use)
src/reference/pq_interface.cairo      Bramble's trait PqSignatureVerifier
tests/lib.cairo                       test crate root
tests/reference_data.cairo            generated reference data: keys A and B, signatures, hashes
tests/bramble_worst.cairo             Bramble's worst fixture
tests/utils.cairo                     felt array edits, pseudo-random felts, class names, deploy helpers
tests/test_*.cairo                    see "Build & test"
scripts/slh_signer.mjs                adapter of Bramble's signer, and SlhDsaSigner for starknet.js
scripts/oz_hashes.mjs                 OZ's acceptance and SNIP-9 V2 hashes
scripts/make_reference_data.mjs       generator of the reference data
scripts/reference_data.json           the same reference data, for the scripts
scripts/package.json                  starknet.js 11.10.8 for the scripts (with package-lock.json)
scripts/check_sizes.sh                sizes against the network limits (shell + jq)
scripts/run_devnet.sh                 declare, deploy and check on a local devnet (sncast)
scripts/devnet_starknetjs.mjs         real transactions on a local devnet with Bramble's signer
target/release/                       Sierra and CASM of the deliverable class
```

## Licences

OZ's and Bramble's MIT licences, and the list of the files that come from each, are in
`THIRD_PARTY_NOTICES.md`.

Design notes (repo root, not versioned):
`docs/superpowers/specs/2026-12-05-oz-slh-dsa-blake2s-account-design.md` and
`docs/superpowers/plans/2026-12-05-oz-slh-dsa-blake2s-account.md`.
