# OZ-style Falcon-512 account with S2morrow's Poseidon signatures (Cairo 2.22)

> **NOT AUDITED.** This is research and test code. The account combines an OpenZeppelin release
> candidate with a verifier written for this package, and nobody has audited the result. Do not
> use it to hold real funds.

## Purpose

One post-quantum Falcon-512 account class, `Falcon512PoseidonAccountUpgradeable`, for users of
OpenZeppelin's Falcon accounts. It is a copy of OpenZeppelin's hint preset: same entry points,
errors, events and key storage. Only the signature check differs. It follows the S2morrow account:
a Poseidon hash-to-point and a 61-felt signature. starknet.js already signs this format with
`accountType: 's2morrow'`.

| Feature | Entry points |
|---|---|
| SRC6 transaction validation and execution | `__validate__`, `__execute__`, `is_valid_signature` / `isValidSignature` |
| Declare and deploy-account validation | `__validate_declare__`, `__validate_deploy__(class_hash, contract_address_salt, public_key: Array<felt252>)` |
| Read the public key | `get_public_key` / `getPublicKey` → `Array<felt252>` (29 felts) |
| Change the public key | `set_public_key(new_public_key: Array<felt252>, signature: Span<felt252>)` / `setPublicKey`: self-call only, plus an acceptance signed by the new key |
| SNIP-9 outside execution V2 | `execute_from_outside_v2`, `is_valid_outside_execution_nonce` |
| Class upgrade | `upgrade(new_class_hash)`: self-call only |
| SRC5 introspection | `supports_interface` (SRC5, SRC6, SRC9 V2) |

- Constructor: `constructor(public_key: Array<felt252>)`.
- Errors, as in OZ's component: `'Falcon512: invalid caller'`, `'Falcon512: invalid public key'`,
  `'Falcon512: invalid signature'`, `'Falcon512: invalid tx version'`, `'Falcon512: unauthorized'`.
- Events, as in OZ's component: `OwnerAdded { new_owner_guid }` and
  `OwnerRemoved { removed_owner_guid }`. A guid is `poseidon_hash_span` of the 29 key felts.
- Key storage: OZ's. So an `upgrade` between this class and OZ's Falcon presets keeps the key, and
  OZ's migration of a Stark account applies.

Unlike S2morrow's account, this account can change its key and upgrade its class.

## Provenance

| Item | Value |
|---|---|
| OpenZeppelin | OpenZeppelin Contracts for Cairo, tag `v4.1.0-rc.0` (pre-release), commit `37b0ce066755a68ee7af44bccb746d02cb0da8a9`, MIT licence |
| From OpenZeppelin, unmodified | `Falcon512AccountComponent`, and the SRC5, SRC9 and Upgradeable components (git dependencies) |
| From OpenZeppelin, copied | `src/account.cairo` is `packages/presets/src/falcon_512_shake_account.cairo` with three changes: the module name, the doc comment, and the verifier (`Falcon512PoseidonVerifier` instead of `Falcon512ShakeVerifier`) |
| S2morrow | https://github.com/feltroidprime/s2morrow, commit `4eff9ab9f5a4eb3d65ea0570dc53813bf9acb12b`, package `falcon`, MIT licence (SPDX: StarkWare Industries Ltd.) |
| From S2morrow, unmodified | `PoseidonHashToPointImpl::hash_to_point`, `ntt_fast`, `unpack_public_key`, `Zq`, `mul_mod`, `sub_mod` (git dependency) |
| From S2morrow, written again | in `src/verifier.cairo`: `center_and_square` (copied, its constant renamed `Q_FELT252`) and `check_relation`, the final loop of `verify_with_msg_point` (`packages/falcon/src/falcon.cairo`) |
| Written for this package | `Falcon512PoseidonVerifier` in `src/verifier.cairo`: the length, salt-length and canonical checks, then S2morrow's functions |
| Date | 2026-12-04 |

Changes in `check_relation`, compared with S2morrow's loop:

- no length `assert!`: `verify` checks the lengths and the encodings before the decoding;
- `return false` at the first coefficient where `NTT(s1)·h ≠ NTT(hint)`, where the original asserts
  `'hint mismatch'`;
- the norm is converted to `u64` with a match (`None` gives false), where the original calls
  `unwrap()`.

## Formats

- **Public key**: 29 felts, the packing of OpenZeppelin and S2morrow: the 512 residues modulo
  q = 12289 of NTT(h), nine base-q digits in each 128-bit half, least significant first; the last
  felt holds eight digits in its low half. Only the canonical encoding is accepted, and not the
  all-zero key (OZ's rule). Constructor calldata: `29`, then the 29 felts. S2morrow's constructor
  takes the 29 felts without the length: such calldata fails here.
- **Signature**: 61 felts, `pack(s1)` (29) ‖ `2` ‖ `salt_0` ‖ `salt_1` ‖ `pack(s1·h)` (29). The `2`
  is the salt length, as in S2morrow's `Serde` layout.
- **Hash-to-point**: S2morrow's Poseidon hash-to-point, with the message `[message_hash]` and the
  salt `[salt_0, salt_1]`. The seed is `poseidon_hash_span([message_hash, salt_0, salt_1])`; 22
  `hades_permutation` rounds are then read in base q to give 512 coefficients.
- **Relation**: `NTT(s1)[i] · h_ntt[i] = NTT(hint)[i]` for every i, and
  `‖c − hint‖² + ‖s1‖² ≤ 34,034,726` (centered norms), where c is the hash point.
- **Key change acceptance**, signed by the new key, unchanged from OZ:
  `Poseidon('StarkNet Message', 'accept_ownership', account_address, poseidon_hash_span(current_key))`.
  For a first migration from a Stark account, the current key is empty (`[]`).

This is the FALCON submission's verification relation, **not FN-DSA (FIPS 206)**.

What each class accepts. S2morrow's column was read in its code at `4eff9ab`; this class's column is
pinned by `tests/test_verifier.cairo` and `tests/test_account.cairo`.

| Signature | S2morrow `FalconAccount` (`4eff9ab`) | This class |
|---|---|---|
| The 61 canonical felts of a valid signature | valid | valid |
| The same, followed by extra felts | valid: the `Serde` decoding ignores the rest | 0 |
| A salt of another length, signed as such | valid | 0 |
| Felt 28 of `s1` or of the hint with a non-zero high half | valid: the high half is ignored | 0 |
| A 128-bit half ≥ q⁹ (felt 28: low half ≥ q⁸) | panic `'bad pack'` | 0 |
| A hint that does not match the key (another key, garbage) | panic `'hint mismatch'` | 0 |
| Too few felts for the layout | 0 | 0 |

"0" means what OZ does: `is_valid_signature` returns 0; `__validate__` and `set_public_key` panic
with `'Falcon512: invalid signature'`. The verifier itself never panics.

## Build & test

Tools used on 2026-12-04:

| Tool | Version | Used by |
|---|---|---|
| Scarb | 2.22.0 (Cairo 2.22.0, Sierra 1.10.0), pinned in `.tool-versions` | build, tests |
| Starknet Foundry (snforge, sncast) | 0.65.0, pinned in `.tool-versions` | tests, `scripts/run_devnet.sh` |
| universal-sierra-compiler | 2.12.0 | `scripts/check_sizes.sh` |
| starkli | 0.3.7 | `scripts/run_devnet.sh` |
| jq | 1.6 | shell scripts |
| Node | 26.12.0 | JavaScript scripts |
| starknet.js | 11.10.8, pinned in `scripts/package.json` | JavaScript scripts |
| starknet-devnet | 0.12.0 | devnet scripts |

asdf resolves `.tool-versions` inside this directory, so run the commands from here:

```bash
scarb --release build                                     # always the release profile
snforge test --release --max-n-steps 5000000              # 38 passing
snforge test --release --max-n-steps 5000000 --gas-report validation_gas  # gas table
scripts/check_sizes.sh                                    # sizes against the network limits
```

The release profile is mandatory: OZ states that dev-profile Falcon Sierra cannot be lowered to
CASM. Scarb prints 221 `unknown manifest field ... scarb-version` warnings, all from OZ's
manifests. They are harmless.

| File | Tests | Covers |
|---|---|---|
| `tests/test_reference_data.cairo` | 2 | the shapes of the reference data; its acceptance and SNIP-9 hashes against OZ's test values |
| `tests/test_verifier.cairo` | 11 | the verifier alone: the reference signatures are valid; other message, other key, changed felts, wrong lengths, salt length, non-canonical felts, OZ's hint layout and the all-zero signature give false; the key checks |
| `tests/test_account.cairo` | 11 | deployment and interfaces; invalid keys and S2morrow's calldata refused; `is_valid_signature` gives `VALIDATED`, or 0 without panic for 17 bad signatures and for a valid signature of another message; validation gas of the three entry points and of OZ's hint preset; `__validate__` panics on a bad signature |
| `tests/test_key_change.cairo` | 14 | `set_public_key` (rotation, events, refusals); `upgrade` (refusals, to and from OZ's hint preset); migration from OZ's Stark account; SNIP-9 V2 (execution, replay, empty signature) |

### Reference data

`tests/reference_data.cairo` and `scripts/reference_data.json` are generated by
`scripts/make_reference_data.mjs` (starknet.js 11.10.8, 2026-12-04). Two fresh key pairs, A and B,
sign with the starknet.js signer, never with falcon-rs. The secret keys stay in memory: they are
never written. Before it writes, the script checks every signature off-chain, and checks its hashes
against OZ's test values. Signatures are random: a new run changes both files, and the tests still
pass.

```bash
(cd scripts && npm ci)                  # once: starknet.js 11.10.8
node scripts/make_reference_data.mjs
```

The generator signs raw hashes (the test message, the acceptances) through a subclass of
`Falcon512Signer` that calls its protected `signRaw`. starknet.js 11.10.8 has no public method for
these hashes in the `'s2morrow'` layout.

## Classes

Built by `scarb --release build` (Scarb 2.22.0, Cairo 2.22.0, Sierra 1.10.0,
`contract_class_version` 0.1.0) into `target/release/`:

| Item | Value |
|---|---|
| Sierra | `oz_falcon512_poseidon_Falcon512PoseidonAccountUpgradeable.contract_class.json` |
| CASM | `oz_falcon512_poseidon_Falcon512PoseidonAccountUpgradeable.compiled_contract_class.json` |
| Class hash | `0x024c8f3dfa5425b4436f859316920f738fdddcc96d42a5c3ed174e084ad20b93` (`starkli class-hash` of the Sierra; the devnet declared the same) |
| Compiled class hash accepted by starknet-devnet 0.12.0 | `0x2f249a8d153f384a9453363263dcf86f24f84eb278bf0bc1c5ffa71b7863145` (sent by sncast 0.65.0 in the declare transaction of `scripts/run_devnet.sh`) |
| Poseidon hash of Scarb's CASM | `0x00b185a13c918cfdd76829f248ead537fe7ecb37a135c1b0f730981f82b4d634` (`starkli class-hash` of the CASM) |

The two compiled class hashes differ for the same CASM because they use two hash functions.
starknet.js 11.10.8 computes both from Scarb's CASM (2026-12-04): `hash.computeCompiledClassHashBlake`
gives the devnet value (BLAKE2s), and `hash.computeCompiledClassHashPoseidon` gives starkli's value.
Use the BLAKE2s value to declare on starknet-devnet 0.12.0.

OZ's hint preset and Stark preset are built too (`build-external-contracts`), for the upgrade and
migration tests only. Their artifacts are git-ignored.

## Sizes

`scripts/check_sizes.sh` is a shell + jq port of OZ's `scripts/falcon_512/check_resources.py`,
without OZ's in-repo budgets. It lowers the class to CASM with universal-sierra-compiler, measures
it, and exits non-zero on any excess. Output of 2026-12-04:

| Metric | Value | Starknet limit |
|---|---|---|
| Sierra felts | 44,771 | 81,920 (55 %) |
| CASM felts (universal-sierra-compiler 2.12.0, the same as Scarb) | 44,916 | 81,920 (55 %) |
| Artifact bytes | 1,611,110 | — |
| Declared class bytes | 1,611,904 | 4,089,446 (39 %) |

The limits are those of OZ's script (Starknet chain-info page). Check them again on network upgrades.

## Validation gas

**snforge** (`tests/test_account.cairo`, `--gas-report validation_gas`, 2026-12-04): Sierra gas of the
call, with key A and `signature_a` over `'BENCH_MSG'`.

| Entry point | This class | OZ's hint preset (same key and message, 60-felt signature) |
|---|---|---|
| `__validate__` | 12,392,994 | 29,307,250 |
| `__validate_declare__` | 12,390,724 | — |
| `__validate_deploy__` | 12,445,124 | — |

The tests print slightly higher values (12,487,774, 12,484,174 and 12,593,174; OZ's hint preset:
29,402,030): `get_unspent_gas()` around the call includes the dispatcher overhead. They assert OZ's
rule: at most 80 M, which is 80 % of the 100 M validation limit.

**starknet-devnet 0.12.0** (`scripts/devnet_starknetjs.mjs`, starknet.js 11.10.8, 2026-12-04): L2 gas
of the validation, read in the transaction traces.

| Transaction | This class | S2morrow `FalconAccount` (class `0x37c7626b50ba517835c9556b53bce57cb6633704bb702f8c2f13a44cf151d5`) |
|---|---|---|
| DEPLOY_ACCOUNT (`__validate_deploy__`) | 25,600,000 | 24,080,000 |
| INVOKE, a STRK transfer (`__validate__`) | 25,560,000 | 24,080,000 |
| Fee of the transfer | 0.026389312 STRK | 0.024949312 STRK |

On the devnet, this class costs 1.5 M (6 %) more than S2morrow's account to validate. The devnet
values are about twice the snforge values for the same check: this package does not explain the
difference. The fees follow the devnet's gas prices.

## Libfuncs

`Scarb.toml` sets no `allowed-libfuncs-list`, so Scarb 2.22.0's default list applies. The release
build reports **no libfunc warning**. Its only warnings are 221 `unknown manifest field` warnings
(208 `package.scarb-version`, 13 `workspace.package.scarb-version`), all from OZ's manifests.

This shows that the class uses no libfunc outside Scarb's default list. It does not prove that a
public network accepts Sierra 1.10.0 or these libfuncs.

## Devnet

Prerequisite: a running `starknet-devnet` (tested with 0.12.0, RPC spec 0.10.2) at
`http://127.0.0.1:5050`. The scripts never start a devnet.

### sncast: `scripts/run_devnet.sh`

The script builds the release artifacts, and imports the first predeployed account as `devnet0`
into `accounts.json` (git-ignored: it holds a private key). Then it:

1. declares the class, checks that the declared class hash equals `starkli class-hash` of the
   release artifact, and prints the compiled class hash of the declare transaction. On a later
   run, it recognises "already declared";
2. deploys one account through the UDC with key A of `scripts/reference_data.json`;
3. calls `get_public_key` (expects `0x1d`, then the 29 felts) and `is_valid_signature`: the 61-felt
   `signature_a` gives `0x56414c4944` (`'VALID'`); the same with one more felt, and the same over
   `msg + 1`, give `0x0`.

Output of 2026-12-04 (the address changes on every run):

```
==> Falcon512PoseidonAccountUpgradeable
  OK   declared class hash = release artifact class hash
  class hash:          0x24c8f3dfa5425b4436f859316920f738fdddcc96d42a5c3ed174e084ad20b93
  compiled class hash: 0x2f249a8d153f384a9453363263dcf86f24f84eb278bf0bc1c5ffa71b7863145
  account address:     0x0481c10395ae06e6823bb6574c5d596c0a558c2c4bf453f0c914bbce99578e9f
  OK   get_public_key = 0x1d (29), then key A
  OK   is_valid_signature(msg, 61-felt signature) = VALIDATED
  OK   is_valid_signature(msg, 62 felts: the signature, then 0) = 0
  OK   is_valid_signature(msg + 1, same signature) = 0
==> All checks passed
```

This account cannot send transactions: the secret key of key A was never stored.

### starknet.js: `scripts/devnet_starknetjs.mjs`

The script uses the starknet.js signer as it is:
`new Falcon512Signer(secretKey, { accountType: 's2morrow' })`, with a fresh key. It does so for this
class and for S2morrow's `FalconAccount`, whose class starknet.js keeps in
`__mocks__/cairo/falcon512Account/` (the directory is the first argument). For each class, it
declares the class if needed, mints 100 STRK on the account address, and sends DEPLOY_ACCOUNT, then
a transfer of 1 STRK, both with `{ skipValidate: false }`. It prints the validation gas read in the
traces (see "Validation gas").

```bash
(cd scripts && npm ci)                  # once: starknet.js 11.10.8
node scripts/devnet_starknetjs.mjs
```

On 2026-12-04, both transactions succeeded on both classes. starknet.js also prints
`WARN: Insufficient transaction data ... with tips`: its tip estimate on a quiet devnet. The run
goes on.

## Key change, and keys made by falcon-rs

This account can change its key with `set_public_key`: the account itself calls it, and the new key
signs OZ's acceptance (see "Formats"). S2morrow's account cannot: its key is fixed at deployment.
`tests/test_key_change.cairo` covers the rotation, the migration from OZ's Stark account, and the
upgrades to and from OZ's hint preset.

starknet.js 11.10.8 cannot sign this acceptance for this class yet: `signOwnershipAcceptance` throws
`Falcon512: an S2morrow account cannot change its key` for `accountType: 's2morrow'`.

The starknet.js guide warns (`www/docs/guides/account/postQuantum.md`, "Keys created with falcon-rs",
starknet.js 11.10.8):

> falcon-rs derives the random seed of each signature from its public salt, so the signatures it
> produced may leak information about the secret key. Use such a key only to keep using an existing
> account. For real funds, generate a new key with `falcon512.generateKeyPair()`. The S2morrow
> account cannot change its key, so this means a new account; an OpenZeppelin account can change
> its key.

This package never uses a falcon-rs signature, not even S2morrow's test data.

## Caveats

- **Not audited**: see the top of this file.
- OZ v4.1.0-rc.0 is a pre-release: its formats may still change before 4.1.0.
- Only starknet-devnet 0.12.0 was tried. Whether a public network accepts Sierra 1.10.0 and these
  libfuncs is not checked.
- The keys of the reference data are test material: their secret keys were never stored. The
  accounts of `scripts/devnet_starknetjs.mjs` use throwaway keys, lost at the end of the run.
- The gas figures are measurements on the reference data of this package, and on one devnet.

## Layout

```
Scarb.toml                       dependencies (OZ by tag, S2morrow by rev), external contracts
Scarb.lock                       pins OZ 37b0ce0 and S2morrow 4eff9ab (tracked on purpose)
.tool-versions                   scarb 2.22.0, starknet-foundry 0.65.0
snfoundry.toml                   sncast profile for the local devnet
src/lib.cairo                    module list
src/verifier.cairo               Falcon512PoseidonVerifier: strict checks, then S2morrow's functions
src/account.cairo                Falcon512PoseidonAccountUpgradeable: OZ's hint preset, other verifier
tests/lib.cairo                  test crate root
tests/reference_data.cairo       generated reference data: keys A and B, signatures, hashes
tests/utils.cairo                packing bounds, felt array edits, class names, deploy helpers
tests/test_reference_data.cairo  reference data against OZ's test values
tests/test_verifier.cairo        the verifier alone
tests/test_account.cairo         deployment, signatures, validation gas
tests/test_key_change.cairo      key change, upgrades, migration, SNIP-9
scripts/make_reference_data.mjs  generator of the reference data
scripts/reference_data.json      the same reference data, for the scripts
scripts/package.json             starknet.js 11.10.8 for the scripts (with package-lock.json)
scripts/check_sizes.sh           sizes against the network limits (shell + jq)
scripts/run_devnet.sh            declare, deploy and check on a local devnet (sncast)
scripts/devnet_starknetjs.mjs    real transactions on a local devnet with the starknet.js signer
target/release/                  Sierra and CASM of the class
```

Design notes (repo root, not versioned):
`docs/superpowers/specs/2026-12-04-oz-falcon512-poseidon-account-design.md` and
`docs/superpowers/plans/2026-12-04-oz-falcon512-poseidon-account.md`.
