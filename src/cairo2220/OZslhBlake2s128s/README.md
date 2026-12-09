# OZ-style SLH-BLAKE2s-128s account (Cairo 2.22)

> **NOT AUDITED.** Experimental code, for test keys only. SLH-BLAKE2s-128s is NOT STANDARD: it keeps
> the structure of FIPS 205's SLH-DSA-128s, with BLAKE2s-256 hashes. Its source may still change the
> format. Do not use it to hold real funds.

## Purpose

`SlhBlake2s128sAccountUpgradeable` is OpenZeppelin's upgradeable account with a verifier of
SLH-BLAKE2s-128s signatures. The verifier is tested against the scheme's own Rust code, run
unmodified: every reference signature and every hash case of the tests comes from it.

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
- Key storage: `SlhDsaAccount_public_key`, a `Vec<felt252>` of 2 felts. The component, its storage
  and its errors keep the names of the OZslhdsaBlake2s package.
- Key change acceptance, signed by the new key, unchanged from OZ:
  `Poseidon('StarkNet Message', 'accept_ownership', account_address, poseidon_hash_span(current_key))`.
  For a first migration from a Stark account, the current key is empty (`[]`).

## Provenance

- The account shell: OpenZeppelin Contracts for Cairo, tag `v4.1.0-rc.0` (commit `37b0ce0`), copied
  through the OZslhdsaBlake2s package and renamed. See `THIRD_PARTY_NOTICES.md`.
- The verifier: the gas-optimized verifier of the OZslhdsaBlake2s package (itself derived from
  Bramble's, commit `18fe190`), with its hashed blocks changed for this scheme.
- The scheme: crate `ledger_core` of https://github.com/starkware-libs/starknet-l1, commit
  `3de81e730c7a78e5ec18a605cc8b45ff1ed952b2` (Apache-2.0). None of its code is copied here; the
  reference tool fetches it as a Cargo dependency.

## Scheme and encoding

FIPS 205's 128s parameters: n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, w = 16, m = 30. Each hash
is a BLAKE2s-256 of `tag length || tag || inputs`: the tag length 8 as 4 little-endian bytes, then an
8-byte tag, `SLH-F/v0`, `SLH-H/v0`, `SLH-T/v0` or `SLH-D/v0` (and `SLH-P/v0`, `SLH-R/v0` for the
signer). Outputs are cut to 16 bytes, 30 for H_msg. The address is 20 bytes, five little-endian
words: `layer | type << 16`, the tree's low and high 32 bits, `key pair | (chain or height) << 16`,
then the hash address or tree index.

| Function | Input | BLAKE2s blocks |
|---|---|---|
| F | framing, PK.seed, address, one value | 1 (64 bytes) |
| H | framing, PK.seed, address, two values | 2 (80 bytes) |
| T_35 (WOTS key) | framing, PK.seed, address, 35 values | 10 (608 bytes) |
| T_14 (FORS roots) | framing, PK.seed, address, 14 values | 5 (272 bytes) |
| H_msg | framing, R, PK.seed, PK.root, M | 2 (123 bytes), no MGF1 |

The account signs `M = 0x00 || 29 || "STARKNET/ACCOUNT-SIGNATURE/v0" || h`, where `h` is the
transaction hash (or any signed hash) as 32 big-endian bytes: FIPS 205's pure interface, with a
context of its own. A signature made for another context, such as the source's transaction
authorizations (`SNPQ/TX-AUTHORIZATION/v0`), is refused.

Encoding on Starknet: a key is 2 felts (`PK.seed`, `PK.root`), a signature 491 felts (`R`, 14 × 13
FORS values, 7 × 44 hypertree values). Each felt holds one 16-byte string as a little-endian integer
below 2^128. The key rule: 2 felts, each below 2^128, not both zero.

**Not the scheme of the OZslhdsaBlake2s package**, despite the close names. That scheme (Bramble's)
hashes FIPS 205's SHA2 layout with BLAKE2s: no tags, a 32-byte address, a shared first block
`PK.seed || 0^48`, H_msg with MGF1, an empty context. Keys and signatures of one scheme are not
valid in the other: an account that upgrades between the two classes keeps its key slot, but needs a
new key of the other scheme (`set_public_key`, in the same transaction as `upgrade`).

## Build & test

Tools used on 2026-12-09:

| Tool | Version | Used by |
|---|---|---|
| Scarb | 2.22.0 (Cairo 2.22.0, Sierra 1.10.0), pinned in `.tool-versions` | build, tests |
| Starknet Foundry (snforge, sncast) | 0.65.0, pinned in `.tool-versions` | tests, `scripts/run_devnet.sh` |
| corelib_imports | 0.1.4, resolved in `Scarb.lock` from the requirement `"0.1.2"` | the verifier's bounded integers |
| Rust (cargo, rustfmt) | 1.96.0 | the reference tool |
| universal-sierra-compiler | 2.12.0 | `scripts/check_sizes.sh` |
| starkli | 0.3.7 | `scripts/run_devnet.sh` |
| jq | 1.6 | shell scripts |
| Node | 26.12.0 | JavaScript scripts |
| starknet.js | 11.10.8, pinned in `scripts/package.json` | JavaScript scripts |
| starknet-devnet | 0.12.0 (a source build) | devnet scripts |

asdf resolves `.tool-versions` inside this directory, so run the commands from here:

```bash
scarb --release build                                         # always the release profile
scarb run test                                                # snforge, 41 tests
(cd scripts/reference_signer && cargo +1.96.0 test --release) # the tool, 6 tests
scripts/check_sizes.sh                                        # sizes against the network limits
```

Scarb prints 221 `unknown manifest field ... scarb-version` warnings, all from OZ's manifests. They
are harmless.

| File | Tests | Covers |
|---|---|---|
| `src/verifier.cairo` (unit tests) | 5 | F, H, T_35, T_14 and H_msg against the tool's answers (`src/hash_cases.cairo`) |
| `tests/test_reference_data.cairo` | 3 | the shapes of the generated data; its acceptance hashes against OZ's formula; key B's PK.seed has its top bit set |
| `tests/test_verifier.cairo` | 6 | accepts 25 reference signatures (deterministic, randomized, hashes 0 and P − 1); refuses changed signatures, other keys and messages, bad lengths and ranges, the source's own context, the other scheme |
| `tests/test_gas.cairo` | 1 | gas of the verifier on 18 signatures, within its budget |
| `tests/test_account.cairo` | 12 | deployment and interfaces; the key checks; `is_valid_signature` gives `VALIDATED`, or 0 without panic; validation gas; `__validate__` panics on a bad signature |
| `tests/test_key_change.cairo` | 14 | `set_public_key` (rotation, events, refusals); `upgrade` (refusals, to OZ's Stark preset and back); migration from OZ's Stark account; SNIP-9 V2 (execution, replay, empty signature) |

### The reference tool and the reference data

`scripts/reference_signer/` is a small Rust program (`reference-signer`). It calls only public
functions of `ledger_core` (`keygen_internal`, `sign_internal`, `verify_internal`, `pure_message`,
the hash functions of `Blake2sSlh`, `SigningKey`, `Authorization`), pinned by its full commit in
`Cargo.toml`, with `Cargo.lock` tracked. It reads one request per line on stdin and answers `ok …` or
`err …`: `pk`, `sign`, `sign-randomized`, `sign-foreign`, `verify`, `verify-foreign`, `f`, `h`, `t`,
`hmsg`. Seeds travel only on its stdin. Signing is deterministic, as in the source (`opt_rand` =
`PK.seed`), unless `sign-randomized` gives an `opt_rand`.

`scripts/make_reference_data.mjs` builds and runs the tool, and writes `tests/reference_data.cairo`,
`src/hash_cases.cairo` and `scripts/reference_data.json`:

- two fixed keys from public seeds: A = `0a`×16 ‖ `1a`×16 ‖ `2a`×16, B = `0b`×16 ‖ `1b`×16 ‖ `fb`×16;
- 26 signatures (`'BENCH_MSG'`, the acceptance and SNIP-9 hashes of OZ's tests at `'SLH_ACCOUNT'`
  and `'SLH_MIGRATION'`, the hashes 0 and P − 1, one randomized signature, one in the source's own
  context, 16 more over `Poseidon('SLH_EXTRA', i)`);
- the other scheme's key, message and signature, from `../OZslhdsaBlake2s/scripts/reference_data.json`;
- the hash cases of the unit tests, with inputs that repeat no byte inside a value.

Before writing, it checks OZ's hash formulas against OZ's test values, and every answer of the tool
(each signature verifies; the randomized one differs; the foreign one verifies only in its own
context; the other scheme fails). The output has no date: a second run writes identical files.

```bash
(cd scripts && npm ci)               # once: starknet.js 11.10.8
node scripts/make_reference_data.mjs # builds the tool on its first run (downloads the crate)
```

## Class

| Class | Class hash | Compiled class hash (devnet) |
|---|---|---|
| `SlhBlake2s128sAccountUpgradeable` | `0x77bbf717b8d23178d2e21e9373e05526cc042c762a4421e65fcb9695f2b4c9c` | `0x5957ed572919e065cf522ceb6d487e81c6303e579ddc4bcbf8e19a8043403e0` |

Built with Scarb 2.22.0, release profile. The compiled class hash is the one starknet-devnet 0.12.0
reported at declaration (`scripts/run_devnet.sh`).

## Sizes

`scripts/check_sizes.sh`, against Starknet's limits of 81,920 bytecode felts and 4,089,446 bytes of
declared class:

| Class | Sierra felts | CASM felts | Declared class bytes |
|---|---:|---:|---:|
| `SlhBlake2s128sAccountUpgradeable` | 11,493 | 23,404 | 600,521 |

## Gas

snforge's Sierra gas (`get_unspent_gas`), the release profile, 2026-12-09.

The verifier alone (`tests/test_gas.cairo`), on 18 signatures (A and B over `'BENCH_MSG'`, and the
16 extras); the cost depends on the signature (the WOTS chain lengths):

| Step | Min | Max |
|---|---:|---:|
| First version | 22,128,182 | 24,092,702 |
| The boxed IV made once per WOTS chain, not at each F step | 21,827,852 (−1.36 %) | 23,741,372 (−1.46 %) |

The test's budget is 23,800,000. Other changes were not tried: the ones left (for example the same
IV box in H, about 230 calls per verification) would save well under 1 %.

Validation of the whole account (`tests/test_account.cairo`, key A over `'BENCH_MSG'`, OZ's budget
80,000,000): `__validate__` 23,559,572, `__validate_declare__` 23,556,172, `__validate_deploy__`
23,568,292. The OZslhdsaBlake2s account gives 23,263,506 for `__validate__`, on its own reference
signature: the two figures come from different signatures, so they only show the same order of
magnitude.

Devnet (`scripts/devnet_starknetjs.mjs`, starknet-devnet 0.12.0): `__validate_deploy__` 93,520,000,
`__validate__` of the transfers 100,120,000 (key A) and 93,520,000 (key B), of `set_public_key`
92,320,000. **These overstate:** starknet-devnet 0.12.0 counts Cairo 1 classes in Cairo steps
(all values are multiples of 40,000), not in Sierra gas as the network does. The transfer at
100,120,000 still passed on the devnet. Quote the snforge values, or a network trace.

## Devnet

Prereq: a running starknet-devnet on `http://127.0.0.1:5050`; the scripts never start one.

- `scripts/run_devnet.sh` (sncast): declares the class, deploys an account through the UDC with key
  A, and checks with read-only calls: `get_public_key`; `is_valid_signature` gives `VALIDATED` for
  A's signature, 0 with one felt more, 0 over another hash, 0 for A's signature in the source's own
  context. All checks passed on 2026-12-09.
- `scripts/devnet_starknetjs.mjs` (starknet.js 11.10.8, `SlhBlake2s128sSigner` of
  `scripts/reference_signer.mjs`): fresh random seeds A and B kept in memory; DEPLOY_ACCOUNT, a
  transfer of 1 STRK, `set_public_key` to B with B's acceptance, a transfer signed by B; then the
  validation gas from the traces. It ran on 2026-12-09 in about 27 s.

A signature by the tool takes well under a second (the generator makes 26 in about 12 s, machine not
checked idle); starknet.js signs each transaction twice (fee estimate, then sending).

## Caveats

- Not audited. Not a FIPS 205 parameter set: no official test data exists for it.
- The scheme's source marks its formats `v0`; a change there (a tag, the address, the context
  format) makes this verifier refuse the new signatures. `upgrade` then moves an account to a fixed
  class, with the same key slot.
- The context `STARKNET/ACCOUNT-SIGNATURE/v0` is this package's choice. A signer must use it exactly.
- Test keys only: the reference seeds are public, and the scripts keep fresh seeds in memory only.
- No starknet.js signer exists yet for this scheme; `SlhDsaSigner` of starknet.js signs the other
  scheme (`accountType: 'blake2s'`).

## Layout

```text
Scarb.toml, Scarb.lock, .tool-versions, snfoundry.toml, .gitignore
README.md, THIRD_PARTY_NOTICES.md
src/
  lib.cairo                  modules; hash_cases for tests only
  account.cairo              the contract SlhBlake2s128sAccountUpgradeable (OZ preset)
  account_component.cairo    OZ's account component, renamed
  signature_verifier.cairo   the verifier trait and the key rule
  verifier.cairo             SlhBlake2s128sVerifier, with its unit tests
  hash_cases.cairo           generated: hash cases of the unit tests
tests/
  lib.cairo, utils.cairo
  reference_data.cairo       generated: keys, signatures, hashes
  test_account.cairo, test_gas.cairo, test_key_change.cairo
  test_reference_data.cairo, test_verifier.cairo
scripts/
  reference_signer/          the Rust reference tool (Cargo.toml, Cargo.lock, src/main.rs)
  reference_signer.mjs       the bridge to the tool, and a starknet.js signer
  make_reference_data.mjs    the generator; reference_data.json is its output
  oz_hashes.mjs              OZ's acceptance and SNIP-9 hashes
  check_sizes.sh, run_devnet.sh, devnet_starknetjs.mjs
  package.json, package-lock.json
```

## Licences

OZ's and Bramble's MIT notices, and the source of the scheme: `THIRD_PARTY_NOTICES.md`.
