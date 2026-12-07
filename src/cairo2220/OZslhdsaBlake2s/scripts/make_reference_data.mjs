// Makes the reference data of the snforge tests and of the devnet scripts.
//
// Two fresh SLH-DSA-BLAKE2s-128s keys, A (first owner) and B (new owner), are made by Bramble's
// unmodified Python signer, which then signs every hash that this script computes. The key files
// live in a fresh temporary folder, deleted at the end, error or not. Before it makes any key, the
// script checks the files of the signer (SHA-256) and its hash formulas against fixed values of
// OpenZeppelin's tests.
//
// Run from the package directory, with the folder research/pq-accounts/ of a clone of Bramble at
// commit 18fe190:
//   node scripts/make_reference_data.mjs <bramble>/research/pq-accounts
// It writes tests/reference_data.cairo and scripts/reference_data.json. The keys are fresh: a new
// run changes all the data, and the tests still pass.

import { randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { num } from 'starknet';
import { acceptHash, acceptHashFromGuid, outsideExecutionHash, text } from './oz_hashes.mjs';
import {
  BRAMBLE_COMMIT,
  REFERENCE_SHA256,
  SIGNER_SHA256,
  checkBramble,
  keygen,
  makeKeyFolder,
  removeKeyFolder,
  signHash,
} from './slh_signer.mjs';

const STARKNETJS = '11.10.8';

// The installed version must be the one that the headers name.
const installed = JSON.parse(
  readFileSync(new URL('./node_modules/starknet/package.json', import.meta.url), 'utf8')
).version;
if (installed !== STARKNETJS) {
  throw new Error(`starknet.js ${STARKNETJS} expected, ${installed} installed`);
}

function check(condition, what) {
  if (!condition) throw new Error(`Check failed: ${what}`);
}

const brambleDir = process.argv[2];
check(brambleDir !== undefined, 'usage: node scripts/make_reference_data.mjs <bramble>/research/pq-accounts');
const signerPath = checkBramble(brambleDir);

// The formulas give OZ's values (packages/test_common/src/falcon_512/ at tag v4.1.0-rc.0).
check(
  acceptHashFromGuid(
    text('FALCON_ACCOUNT'),
    0x1c017f6368c49d94e2fee2cebcac6def11fd9d75dd9042216f630dac0376c4n
  ) === 0x4e62665f5de5d234888da2b01cedcd1c3ed0b70149a6697d6c881b38021c0an,
  "the acceptance formula gives OZ's accept_ownership_hash() of rotation_fixture.cairo"
);
check(
  acceptHash(text('FALCON_MIGRATION'), []) ===
    0x4cd1d8e37687d438b941364f25ae8c1d3198903239a23dd49add4f3c250a61bn,
  "the migration acceptance hash equals OZ's accept_ownership_hash() of migration_fixture.cairo"
);
check(
  outsideExecutionHash(text('FALCON_ACCOUNT')) ===
    0x6b92f58cb9070d5700b3dfbc62e82131a570bc1d2ca9133db3842f94eceeac4n,
  "the SNIP-9 hash equals OZ's outside_execution_hash() of rotation_fixture.cairo"
);

// The values of this package's tests.
const msg = text('BENCH_MSG');
const accountAddress = text('SLH_DSA_ACCOUNT');
const migrationAddress = text('SLH_DSA_MIGRATION');
// 8 random hashes for the differential tests. 31 random bytes always make a felt.
const extraMessages = Array.from({ length: 8 }, () => BigInt(`0x${randomBytes(31).toString('hex')}`));

const keyFolder = makeKeyFolder();
let data;
try {
  const keyFileA = join(keyFolder, 'a.key');
  const keyFileB = join(keyFolder, 'b.key');
  const publicKeyA = await keygen(signerPath, keyFileA);
  const publicKeyB = await keygen(signerPath, keyFileB);

  // B takes over from A at SLH_DSA_ACCOUNT. A takes over an empty key at SLH_DSA_MIGRATION, as
  // after the upgrade of a Stark account to this class.
  const acceptHashAToB = acceptHash(accountAddress, publicKeyA);
  const acceptHashMigration = acceptHash(migrationAddress, []);
  const outsideHash = outsideExecutionHash(accountAddress);

  let count = 0;
  // One signature at a time, in this order: the progress line numbers them 1 to 14.
  const sign = async (name, keyFile, value) => {
    count += 1;
    console.log(`signature ${count}/14: ${name}`);
    return signHash(signerPath, keyFile, value);
  };

  // Extra i is signed by A when i is even, by B when i is odd.
  const extraKeyFiles = extraMessages.map((_, i) => (i % 2 === 0 ? keyFileA : keyFileB));
  data = {
    public_key_a: publicKeyA,
    public_key_b: publicKeyB,
    msg: num.toHex(msg),
    msg_plus_one: num.toHex(msg + 1n),
    signature_a: await sign('signature_a', keyFileA, msg),
    signature_b: await sign('signature_b', keyFileB, msg),
    account_address: num.toHex(accountAddress),
    accept_hash_a_to_b: num.toHex(acceptHashAToB),
    acceptance_b: await sign('acceptance_b', keyFileB, acceptHashAToB),
    acceptance_a_over_a_to_b: await sign('acceptance_a_over_a_to_b', keyFileA, acceptHashAToB),
    migration_address: num.toHex(migrationAddress),
    accept_hash_migration: num.toHex(acceptHashMigration),
    acceptance_migration_a: await sign('acceptance_migration_a', keyFileA, acceptHashMigration),
    outside_execution_hash: num.toHex(outsideHash),
    outside_execution_signature_b: await sign(
      'outside_execution_signature_b',
      keyFileB,
      outsideHash
    ),
    extra_messages: extraMessages.map((value) => num.toHex(value)),
    extra_public_keys: extraMessages.map((_, i) => (i % 2 === 0 ? publicKeyA : publicKeyB)),
    extra_signatures: [],
    bramble_commit: BRAMBLE_COMMIT,
    starknetjs: STARKNETJS,
    date: new Date().toISOString().slice(0, 10),
  };
  for (const [i, value] of extraMessages.entries()) {
    data.extra_signatures.push(await sign(`extra_signatures[${i}]`, extraKeyFiles[i], value));
  }
} finally {
  removeKeyFolder(keyFolder);
  console.log(`key folder removed: ${keyFolder}`);
}

// One Cairo function per value, with a comment that says what it is.
function cairoArray(name, comment, values) {
  const lines = values.map((value) => `        ${value},`).join('\n');
  return `// ${comment}\npub fn ${name}() -> Array<felt252> {\n    array![\n${lines}\n    ]\n}\n`;
}
function cairoArrays(name, comment, arrays) {
  const items = arrays
    .map((values) => {
      const lines = values.map((value) => `            ${value},`).join('\n');
      return `        array![\n${lines}\n        ],`;
    })
    .join('\n');
  return `// ${comment}\npub fn ${name}() -> Array<Array<felt252>> {\n    array![\n${items}\n    ]\n}\n`;
}
function cairoFelt(name, comment, value) {
  return `// ${comment}\npub fn ${name}() -> felt252 {\n    ${value}\n}\n`;
}
function cairoAddress(name, comment, value) {
  return `// ${comment}\npub fn ${name}() -> ContractAddress {\n    ${value}.try_into().unwrap()\n}\n`;
}

const cairo = [
  `// Generated by scripts/make_reference_data.mjs on ${data.date} (hashes by starknet.js ${STARKNETJS}). Do not edit.`,
  `// Fresh test keys, made and used by Bramble's unmodified signer at commit ${BRAMBLE_COMMIT}:`,
  `// signer/slh_signer.py SHA-256 ${SIGNER_SHA256},`,
  `// scripts/slh_dsa_ref.py SHA-256 ${REFERENCE_SHA256}. Test material only.`,
  '',
  'use starknet::ContractAddress;',
  '',
  cairoArray('public_key_a', 'Key A (first owner): PK.seed, PK.root.', data.public_key_a),
  cairoArray('public_key_b', 'Key B (new owner): PK.seed, PK.root.', data.public_key_b),
  cairoFelt('msg', "'BENCH_MSG', the message of OZ's tests and of Bramble's main fixture.", data.msg),
  cairoArray('signature_a', 'A over msg(): 491 felts.', data.signature_a),
  cairoArray('signature_b', 'B over msg(): 491 felts.', data.signature_b),
  cairoAddress('account_address', "'SLH_DSA_ACCOUNT', the account of the key-change tests.", data.account_address),
  cairoFelt(
    'accept_hash_a_to_b',
    'Acceptance hash at account_address() while the key is A.',
    data.accept_hash_a_to_b
  ),
  cairoArray('acceptance_b', 'B over accept_hash_a_to_b(): 491 felts.', data.acceptance_b),
  cairoArray(
    'acceptance_a_over_a_to_b',
    'A over accept_hash_a_to_b(): the right hash, signed by the wrong key.',
    data.acceptance_a_over_a_to_b
  ),
  cairoAddress(
    'migration_address',
    "'SLH_DSA_MIGRATION', the account of the migration tests.",
    data.migration_address
  ),
  cairoFelt(
    'accept_hash_migration',
    'Acceptance hash at migration_address() while the key is empty.',
    data.accept_hash_migration
  ),
  cairoArray(
    'acceptance_migration_a',
    'A over accept_hash_migration(): 491 felts.',
    data.acceptance_migration_a
  ),
  cairoFelt(
    'outside_execution_hash',
    'SNIP-9 V2 hash at account_address(): ANY_CALLER, nonce 5, execute_after 10, execute_before 20, no calls, SN_SEPOLIA.',
    data.outside_execution_hash
  ),
  cairoArray(
    'outside_execution_signature_b',
    'B over outside_execution_hash(): 491 felts.',
    data.outside_execution_signature_b
  ),
  cairoArray('extra_messages', '8 random hashes, for the differential tests.', data.extra_messages),
  cairoArrays(
    'extra_public_keys',
    'The key of each extra signature: A when i is even, B when i is odd.',
    data.extra_public_keys
  ),
  cairoArrays(
    'extra_signatures',
    'Extra signature i: extra_public_keys()[i] over extra_messages()[i].',
    data.extra_signatures
  ),
].join('\n');

const cairoFile = new URL('../tests/reference_data.cairo', import.meta.url);
const jsonFile = new URL('./reference_data.json', import.meta.url);
writeFileSync(cairoFile, cairo);
writeFileSync(jsonFile, `${JSON.stringify(data, null, 2)}\n`);
console.log('All checks passed');
console.log(`Written: ${cairoFile.pathname}`);
console.log(`Written: ${jsonFile.pathname}`);
