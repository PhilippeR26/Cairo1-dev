// Makes the reference data of the snforge tests and of the devnet scripts.
//
// Two fresh Falcon-512 key pairs, A and B, sign with the starknet.js signer, never with falcon-rs:
// falcon-rs derives its sampler seed from the public salt, so its signatures may leak the key.
// Before it writes anything, the script checks every signature off-chain, and checks its hashes
// against fixed values of OpenZeppelin's tests. The secret keys stay in memory.
//
// Run from the package directory: node scripts/make_reference_data.mjs
// It writes tests/reference_data.cairo and scripts/reference_data.json. Signatures are random:
// a new run changes them, and the tests still pass.

import { readFileSync, writeFileSync } from 'node:fs';
import { CairoBytes31, constants, hash, num, outsideExecution, typedData } from 'starknet';
import { Falcon512Signer, falcon512 } from 'starknet/falcon';

const STARKNETJS = '11.10.8';

// The installed version must be the one that the headers name.
const installed = JSON.parse(
  readFileSync(new URL('./node_modules/starknet/package.json', import.meta.url), 'utf8')
).version;
if (installed !== STARKNETJS) {
  throw new Error(`starknet.js ${STARKNETJS} expected, ${installed} installed`);
}

// Signs a hash that this script computes itself. signRaw is the protected method that every
// starknet.js signer uses to sign a hash, in the layout of its account type. A subclass can
// call it (starknet.js src/falcon/SECURITY.md).
class HashSigner extends Falcon512Signer {
  signHash(value) {
    return this.signRaw(num.toHex(value));
  }
}

// A short string as a felt, as Cairo reads 'BENCH_MSG'.
function text(value) {
  return CairoBytes31.fromText(value).toBigInt();
}

function poseidon(values) {
  return BigInt(hash.computePoseidonHashOnElements(values));
}

// OZ's acceptance hash of a key change:
// Poseidon('StarkNet Message', 'accept_ownership', account address, guid of the current key).
function acceptHashFromGuid(address, currentKeyGuid) {
  return poseidon([text('StarkNet Message'), text('accept_ownership'), address, currentKeyGuid]);
}

// The guid of a key is the Poseidon hash of its felts. An empty key has a guid too.
function acceptHash(address, currentKey) {
  return acceptHashFromGuid(address, poseidon(currentKey));
}

function check(condition, what) {
  if (!condition) throw new Error(`Check failed: ${what}`);
}

// A is the first owner, B the new owner. Each signer keeps its own copy of the secret key, so
// the arrays are wiped once the signers exist.
const secretKeyA = falcon512.generateKeyPair().secretKey;
const secretKeyB = falcon512.generateKeyPair().secretKey;
const signerA = new HashSigner(secretKeyA, { accountType: 's2morrow' });
const ozHintSignerA = new HashSigner(secretKeyA, { accountType: 'oz-hint' });
const signerB = new HashSigner(secretKeyB, { accountType: 's2morrow' });
secretKeyA.fill(0);
secretKeyB.fill(0);
const publicKeyA = signerA.getPackedPublicKey();
const publicKeyB = signerB.getPackedPublicKey();

// The values of OZ's tests.
const msg = text('BENCH_MSG');
const accountAddress = text('FALCON_ACCOUNT');
const migrationAddress = text('FALCON_MIGRATION');

// Acceptances: B takes over from A at FALCON_ACCOUNT. A takes over an empty key at
// FALCON_MIGRATION, as after the upgrade of a Stark account to this class.
const acceptHashAToB = acceptHash(accountAddress, publicKeyA);
const acceptHashMigration = acceptHash(migrationAddress, []);

// SNIP-9 V2 outside execution at FALCON_ACCOUNT, with the parameters of OZ's tests.
const outsideTypedData = outsideExecution.getTypedData(
  constants.StarknetChainId.SN_SEPOLIA,
  { caller: constants.OutsideExecutionCallerAny, execute_after: 10, execute_before: 20 },
  5,
  [],
  '2'
);
const outsideHash = BigInt(typedData.getMessageHash(outsideTypedData, accountAddress));

const signatureA = await signerA.signHash(msg);
const signatureB = await signerB.signHash(msg);
const ozHintSignatureA = await ozHintSignerA.signHash(msg);
const acceptanceB = await signerB.signHash(acceptHashAToB);
const acceptanceMigrationA = await signerA.signHash(acceptHashMigration);
const outsideSignatureB = await signerB.signMessage(outsideTypedData, num.toHex(accountAddress));

// Each signature has the length of its layout, and is valid off-chain for its hash and key.
const signatures = [
  ['signature_a', signatureA, msg, publicKeyA, 's2morrow', 61],
  ['signature_b', signatureB, msg, publicKeyB, 's2morrow', 61],
  ['oz_hint_signature_a', ozHintSignatureA, msg, publicKeyA, 'oz-hint', 60],
  ['acceptance_b', acceptanceB, acceptHashAToB, publicKeyB, 's2morrow', 61],
  ['acceptance_migration_a', acceptanceMigrationA, acceptHashMigration, publicKeyA, 's2morrow', 61],
  ['outside_execution_signature_b', outsideSignatureB, outsideHash, publicKeyB, 's2morrow', 61],
];
for (const [name, signature, signedHash, publicKey, accountType, length] of signatures) {
  check(Array.isArray(signature) && signature.length === length, `${name} has ${length} felts`);
  check(falcon512.verify(signature, signedHash, publicKey, { accountType }), `${name} is valid`);
}

// The hashes equal OZ's (packages/test_common/src/falcon_512/ at tag v4.1.0-rc.0).
check(
  acceptHashFromGuid(
    accountAddress,
    0x1c017f6368c49d94e2fee2cebcac6def11fd9d75dd9042216f630dac0376c4n
  ) === 0x4e62665f5de5d234888da2b01cedcd1c3ed0b70149a6697d6c881b38021c0an,
  "the acceptance formula gives OZ's accept_ownership_hash() of rotation_fixture.cairo"
);
check(
  acceptHashMigration === 0x4cd1d8e37687d438b941364f25ae8c1d3198903239a23dd49add4f3c250a61bn,
  "the migration acceptance hash equals OZ's accept_ownership_hash() of migration_fixture.cairo"
);
check(
  outsideHash === 0x6b92f58cb9070d5700b3dfbc62e82131a570bc1d2ca9133db3842f94eceeac4n,
  "the SNIP-9 hash equals OZ's outside_execution_hash() of rotation_fixture.cairo"
);

const hex = (value) => num.toHex(value);
const hexArray = (values) => values.map((value) => num.toHex(value));
const date = new Date().toISOString().slice(0, 10);

const data = {
  public_key_a: hexArray(publicKeyA),
  public_key_b: hexArray(publicKeyB),
  msg: hex(msg),
  msg_plus_one: hex(msg + 1n),
  signature_a: hexArray(signatureA),
  signature_b: hexArray(signatureB),
  oz_hint_signature_a: hexArray(ozHintSignatureA),
  account_address: hex(accountAddress),
  accept_hash_a_to_b: hex(acceptHashAToB),
  acceptance_b: hexArray(acceptanceB),
  migration_address: hex(migrationAddress),
  accept_hash_migration: hex(acceptHashMigration),
  acceptance_migration_a: hexArray(acceptanceMigrationA),
  outside_execution_hash: hex(outsideHash),
  outside_execution_signature_b: hexArray(outsideSignatureB),
  starknetjs: STARKNETJS,
  date,
};

// One Cairo function per value, with a comment that says what it is.
function cairoArray(name, comment, values) {
  const lines = values.map((value) => `        ${value},`).join('\n');
  return `// ${comment}\npub fn ${name}() -> Array<felt252> {\n    array![\n${lines}\n    ]\n}\n`;
}
function cairoFelt(name, comment, value) {
  return `// ${comment}\npub fn ${name}() -> felt252 {\n    ${value}\n}\n`;
}
function cairoAddress(name, comment, value) {
  return `// ${comment}\npub fn ${name}() -> ContractAddress {\n    ${value}.try_into().unwrap()\n}\n`;
}

const cairo = [
  `// Generated by scripts/make_reference_data.mjs with starknet.js ${STARKNETJS} on ${date}. Do not edit.`,
  '// Fresh test keys, signed by the starknet.js signer (never falcon-rs). Test material only.',
  '',
  'use starknet::ContractAddress;',
  '',
  cairoArray('public_key_a', 'Key A (first owner): 29 packed felts.', data.public_key_a),
  cairoArray('public_key_b', 'Key B (new owner): 29 packed felts.', data.public_key_b),
  cairoFelt('msg', "'BENCH_MSG', the message of OZ's tests.", data.msg),
  cairoArray('signature_a', 'A over msg(): 61 felts, S2morrow layout.', data.signature_a),
  cairoArray('signature_b', 'B over msg(): 61 felts, S2morrow layout.', data.signature_b),
  cairoArray(
    'oz_hint_signature_a',
    "A over msg(): 60 felts, layout of OZ's hint preset (SHAKE-256 hash-to-point).",
    data.oz_hint_signature_a
  ),
  cairoAddress('account_address', "'FALCON_ACCOUNT', the account of OZ's tests.", data.account_address),
  cairoFelt(
    'accept_hash_a_to_b',
    'Acceptance hash at account_address() while the key is A.',
    data.accept_hash_a_to_b
  ),
  cairoArray('acceptance_b', 'B over accept_hash_a_to_b(): 61 felts.', data.acceptance_b),
  cairoAddress(
    'migration_address',
    "'FALCON_MIGRATION', the account of OZ's migration tests.",
    data.migration_address
  ),
  cairoFelt(
    'accept_hash_migration',
    'Acceptance hash at migration_address() while the key is empty.',
    data.accept_hash_migration
  ),
  cairoArray(
    'acceptance_migration_a',
    'A over accept_hash_migration(): 61 felts.',
    data.acceptance_migration_a
  ),
  cairoFelt(
    'outside_execution_hash',
    'SNIP-9 V2 hash at account_address(): ANY_CALLER, nonce 5, execute_after 10, execute_before 20, no calls, SN_SEPOLIA.',
    data.outside_execution_hash
  ),
  cairoArray(
    'outside_execution_signature_b',
    'B over outside_execution_hash(), through signMessage: 61 felts.',
    data.outside_execution_signature_b
  ),
].join('\n');

const cairoFile = new URL('../tests/reference_data.cairo', import.meta.url);
const jsonFile = new URL('./reference_data.json', import.meta.url);
writeFileSync(cairoFile, cairo);
writeFileSync(jsonFile, `${JSON.stringify(data, null, 2)}\n`);
console.log('All checks passed');
console.log(`Written: ${cairoFile.pathname}`);
console.log(`Written: ${jsonFile.pathname}`);
