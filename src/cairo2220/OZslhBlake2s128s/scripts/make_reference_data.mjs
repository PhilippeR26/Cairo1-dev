// Makes the reference data of the snforge tests and of the devnet scripts.
//
// Two fixed SLH-BLAKE2s-128s keys, A (first owner) and B (new owner), come from fixed seeds: they
// are public test material. The reference tool (scripts/reference_signer/), which runs the
// scheme's source code unmodified, makes the keys, signs every hash that this script computes,
// and computes the hash cases of the verifier's unit tests. Before it writes anything, the script
// checks the OZ hash formulas against fixed values of OpenZeppelin's tests, and every answer of
// the tool.
//
// Run from the package directory: node scripts/make_reference_data.mjs
// It writes tests/reference_data.cairo, src/hash_cases.cairo and scripts/reference_data.json.
// The output has no date: a second run writes identical files.

import { readFileSync, writeFileSync } from 'node:fs';
import { hash, num } from 'starknet';
import { acceptHash, acceptHashFromGuid, outsideExecutionHash, text } from './oz_hashes.mjs';
import {
  SCHEME_SOURCE_COMMIT,
  buildReferenceSigner,
  bytesToFelts,
  hashBytes,
  publicKey,
  sign,
  signForeign,
  signRandomized,
  startReferenceSigner,
  verify,
  verifyForeign,
} from './reference_signer.mjs';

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

// Fixed seeds: SK.seed ‖ SK.prf ‖ PK.seed, 16 bytes each. B's PK.seed bytes are 0xfb, so its
// little-endian felt has its top bit set.
const SEED_A = `${'0a'.repeat(16)}${'1a'.repeat(16)}${'2a'.repeat(16)}`;
const SEED_B = `${'0b'.repeat(16)}${'1b'.repeat(16)}${'fb'.repeat(16)}`;
// The largest felt: P − 1.
const FELT_MAX = 0x800000000000011000000000000000000000000000000000000000000000000n;

// The values of this package's tests.
const msg = text('BENCH_MSG');
const accountAddress = text('SLH_ACCOUNT');
const migrationAddress = text('SLH_MIGRATION');
const extraMessages = Array.from({ length: 16 }, (_, i) =>
  BigInt(hash.computePoseidonHashOnElements([text('SLH_EXTRA'), i]))
);
// The other scheme (the OZslhdsaBlake2s package): a key, a message and a signature of it.
const otherScheme = JSON.parse(
  readFileSync(new URL('../../OZslhdsaBlake2s/scripts/reference_data.json', import.meta.url), 'utf8')
);

// Hex of 16 bytes: byte j is (start + 16 i + j) mod 256.
function bytesFrom(start, i) {
  return Array.from({ length: 16 }, (_, j) =>
    ((start + 16 * i + j) % 256).toString(16).padStart(2, '0')
  ).join('');
}
// The address of the hash cases: layer, tree, type, key pair, chain or height, hash or index.
const CASE_ADRS = [3n, 0x123456789abcden, 2n, 511n, 7n, 3735928559n];
const CASE_ADRS_FIELDS = CASE_ADRS.map((value) => value.toString()).join(' ');
const CASE_PK_SEED = bytesFrom(0x00, 0);

buildReferenceSigner();
const tool = startReferenceSigner();
let data;
let cases;
try {
  const publicKeyA = await publicKey(tool, SEED_A);
  const publicKeyB = await publicKey(tool, SEED_B);

  // B takes over from A at SLH_ACCOUNT. A takes over an empty key at SLH_MIGRATION, as after the
  // upgrade of a Stark account to this class.
  const acceptHashAToB = acceptHash(accountAddress, publicKeyA);
  const acceptHashMigration = acceptHash(migrationAddress, []);
  const outsideHash = outsideExecutionHash(accountAddress);

  let count = 0;
  const total = 26;
  // One signature at a time, in this order: the progress line numbers them 1 to 26.
  const progress = (name) => {
    count += 1;
    console.log(`signature ${count}/${total}: ${name}`);
  };
  const signNamed = async (name, seed, value) => {
    progress(name);
    return sign(tool, seed, value);
  };

  data = {
    public_key_a: publicKeyA,
    public_key_b: publicKeyB,
    msg: num.toHex(msg),
    msg_plus_one: num.toHex(msg + 1n),
    signature_a: await signNamed('signature_a', SEED_A, msg),
    signature_b: await signNamed('signature_b', SEED_B, msg),
    account_address: num.toHex(accountAddress),
    accept_hash_a_to_b: num.toHex(acceptHashAToB),
    acceptance_b: await signNamed('acceptance_b', SEED_B, acceptHashAToB),
    acceptance_a_over_a_to_b: await signNamed('acceptance_a_over_a_to_b', SEED_A, acceptHashAToB),
    migration_address: num.toHex(migrationAddress),
    accept_hash_migration: num.toHex(acceptHashMigration),
    acceptance_migration_a: await signNamed('acceptance_migration_a', SEED_A, acceptHashMigration),
    outside_execution_hash: num.toHex(outsideHash),
    outside_execution_signature_b: await signNamed('outside_execution_signature_b', SEED_B, outsideHash),
    signature_zero_a: await signNamed('signature_zero_a', SEED_A, 0n),
    signature_max_a: await signNamed('signature_max_a', SEED_A, FELT_MAX),
    signature_randomized_a: undefined,
    signature_foreign_context_a: undefined,
    other_scheme_public_key: otherScheme.public_key_a,
    other_scheme_msg: otherScheme.msg,
    other_scheme_signature: otherScheme.signature_a,
    extra_messages: extraMessages.map((value) => num.toHex(value)),
    extra_public_keys: extraMessages.map((_, i) => (i % 2 === 0 ? publicKeyA : publicKeyB)),
    extra_signatures: [],
    scheme_source_commit: SCHEME_SOURCE_COMMIT,
    starknetjs: STARKNETJS,
  };
  progress('signature_randomized_a');
  data.signature_randomized_a = await signRandomized(tool, SEED_A, msg, '5a'.repeat(16));
  progress('signature_foreign_context_a');
  data.signature_foreign_context_a = await signForeign(tool, SEED_A, msg);
  // Extra i is signed by A when i is even, by B when i is odd.
  for (const [i, value] of extraMessages.entries()) {
    const seed = i % 2 === 0 ? SEED_A : SEED_B;
    data.extra_signatures.push(await signNamed(`extra_signatures[${i}]`, seed, value));
  }

  // Every signature verifies in this account's context.
  const signed = [
    ['signature_a', publicKeyA, msg],
    ['signature_b', publicKeyB, msg],
    ['acceptance_b', publicKeyB, acceptHashAToB],
    ['acceptance_a_over_a_to_b', publicKeyA, acceptHashAToB],
    ['acceptance_migration_a', publicKeyA, acceptHashMigration],
    ['outside_execution_signature_b', publicKeyB, outsideHash],
    ['signature_zero_a', publicKeyA, 0n],
    ['signature_max_a', publicKeyA, FELT_MAX],
    ['signature_randomized_a', publicKeyA, msg],
  ];
  for (const [name, key, value] of signed) {
    check(await verify(tool, key, value, data[name]), `${name} verifies`);
  }
  for (const [i, value] of extraMessages.entries()) {
    const ok = await verify(tool, data.extra_public_keys[i], value, data.extra_signatures[i]);
    check(ok, `extra_signatures[${i}] verifies`);
  }
  check(
    data.signature_randomized_a.join() !== data.signature_a.join(),
    'signature_randomized_a differs from signature_a'
  );
  check(
    await verifyForeign(tool, publicKeyA, msg, data.signature_foreign_context_a),
    "signature_foreign_context_a verifies in the source's own context"
  );
  check(
    !(await verify(tool, publicKeyA, msg, data.signature_foreign_context_a)),
    "signature_foreign_context_a fails in this account's context"
  );
  check(
    !(await verify(tool, otherScheme.public_key_a, BigInt(otherScheme.msg), otherScheme.signature_a)),
    "the other scheme's signature fails"
  );

  // The hash cases. No byte repeats inside a value, so a byte-order mistake changes the result.
  const nodeFelt = (hex) => bytesToFelts(hex)[0];
  const ask = async (line, bytes) => {
    const body = await tool.request(line);
    check(body.length === 2 * bytes, `${line.split(' ')[0]} answers ${bytes} bytes`);
    return body;
  };
  const fValue = bytesFrom(0x10, 0);
  const hLeft = bytesFrom(0x20, 0);
  const hRight = bytesFrom(0x30, 0);
  const t35 = Array.from({ length: 35 }, (_, i) => bytesFrom(0x40, i));
  const t14 = Array.from({ length: 14 }, (_, i) => bytesFrom(0x80, i));
  const hMsgR = bytesFrom(0x40, 0);
  const hMsgSeed = bytesFrom(0x50, 0);
  const hMsgRoot = bytesFrom(0x60, 0);
  const prefix = `${CASE_PK_SEED} ${CASE_ADRS_FIELDS}`;
  const digest = await ask(`hmsg ${hMsgR} ${hMsgSeed} ${hMsgRoot} ${hashBytes(FELT_MAX)}`, 30);
  cases = {
    pk_seed: nodeFelt(CASE_PK_SEED),
    f: [nodeFelt(fValue), nodeFelt(await ask(`f ${prefix} ${fValue}`, 16))],
    h: [nodeFelt(hLeft), nodeFelt(hRight), nodeFelt(await ask(`h ${prefix} ${hLeft} ${hRight}`, 16))],
    t35: [t35.map(nodeFelt), nodeFelt(await ask(`t ${prefix} ${t35.join('')}`, 16))],
    t14: [t14.map(nodeFelt), nodeFelt(await ask(`t ${prefix} ${t14.join('')}`, 16))],
    h_msg: [
      num.toHex(FELT_MAX),
      nodeFelt(hMsgR),
      nodeFelt(hMsgSeed),
      nodeFelt(hMsgRoot),
      digest.match(/../g).map((byte) => `0x${byte}`),
    ],
  };
} finally {
  tool.close();
}
console.log('All checks passed');

const HEADER = [
  `// Generated by scripts/make_reference_data.mjs (reference signer on ledger_core at ${SCHEME_SOURCE_COMMIT}, starknet.js ${STARKNETJS}). Do not edit.`,
  '// Fixed test keys: public test material.',
];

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
function cairoValue(name, comment, type, value) {
  return `// ${comment}\npub fn ${name}() -> ${type} {\n    ${value}\n}\n`;
}
function cairoList(values) {
  return `array![${values.join(', ')}]`;
}

const referenceCairo = [
  ...HEADER,
  '',
  'use starknet::ContractAddress;',
  '',
  cairoArray('public_key_a', 'Key A (first owner): PK.seed, PK.root.', data.public_key_a),
  cairoArray('public_key_b', "Key B (new owner): PK.seed, PK.root. PK.seed's top bit is set.", data.public_key_b),
  cairoFelt('msg', "'BENCH_MSG', the message of OZ's tests.", data.msg),
  cairoArray('signature_a', 'A over msg(): 491 felts.', data.signature_a),
  cairoArray('signature_b', 'B over msg(): 491 felts.', data.signature_b),
  cairoAddress('account_address', "'SLH_ACCOUNT', the account of the key-change tests.", data.account_address),
  cairoFelt('accept_hash_a_to_b', 'Acceptance hash at account_address() while the key is A.', data.accept_hash_a_to_b),
  cairoArray('acceptance_b', 'B over accept_hash_a_to_b(): 491 felts.', data.acceptance_b),
  cairoArray(
    'acceptance_a_over_a_to_b',
    'A over accept_hash_a_to_b(): the right hash, signed by the wrong key.',
    data.acceptance_a_over_a_to_b
  ),
  cairoAddress('migration_address', "'SLH_MIGRATION', the account of the migration tests.", data.migration_address),
  cairoFelt(
    'accept_hash_migration',
    'Acceptance hash at migration_address() while the key is empty.',
    data.accept_hash_migration
  ),
  cairoArray('acceptance_migration_a', 'A over accept_hash_migration(): 491 felts.', data.acceptance_migration_a),
  cairoFelt(
    'outside_execution_hash',
    'SNIP-9 V2 hash at account_address(): ANY_CALLER, nonce 5, execute_after 10, execute_before 20, no calls, SN_SEPOLIA.',
    data.outside_execution_hash
  ),
  cairoArray('outside_execution_signature_b', 'B over outside_execution_hash(): 491 felts.', data.outside_execution_signature_b),
  cairoArray('signature_zero_a', 'A over the hash 0.', data.signature_zero_a),
  cairoArray('signature_max_a', 'A over the hash P - 1, the largest felt.', data.signature_max_a),
  cairoArray(
    'signature_randomized_a',
    'A over msg() with opt_rand 0x5a x 16 instead of PK.seed: a randomized signature.',
    data.signature_randomized_a
  ),
  cairoArray(
    'signature_foreign_context_a',
    "A over msg() in the scheme source's own transaction context: valid there, not here.",
    data.signature_foreign_context_a
  ),
  cairoArray(
    'other_scheme_public_key',
    'A key of the OZslhdsaBlake2s package (the other BLAKE2s scheme).',
    data.other_scheme_public_key
  ),
  cairoFelt('other_scheme_msg', 'The message that other_scheme_signature() signs.', data.other_scheme_msg),
  cairoArray(
    'other_scheme_signature',
    'A signature of the other scheme under other_scheme_public_key(): 491 felts.',
    data.other_scheme_signature
  ),
  cairoArray('extra_messages', "16 hashes: Poseidon('SLH_EXTRA', i).", data.extra_messages),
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

const adrsText = `(${CASE_ADRS.map((value) => num.toHex(value)).join(', ')})`;
const hashCasesCairo = [
  ...HEADER,
  '// Hash cases of the verifier: inputs with no repeated byte inside a value, and the answers of',
  "// the scheme source's code. Values are 16-byte strings as little-endian u128.",
  '',
  cairoValue('case_pk_seed', 'PK.seed: bytes 0x00 to 0x0f.', 'u128', cases.pk_seed),
  cairoValue(
    'case_adrs',
    'Layer, tree, type, key pair, chain or height, hash or index.',
    '(u32, u64, u32, u32, u32, u32)',
    adrsText
  ),
  cairoValue('case_f', 'F: the value (bytes 0x10 to 0x1f), then the expected node.', '(u128, u128)', `(${cases.f.join(', ')})`),
  cairoValue(
    'case_h',
    'H: left (bytes 0x20 to 0x2f), right (0x30 to 0x3f), then the expected node.',
    '(u128, u128, u128)',
    `(${cases.h.join(', ')})`
  ),
  cairoValue(
    'case_t35',
    'T_35: value i holds bytes (0x40 + 16 i + j) mod 256; then the expected node.',
    '(Array<u128>, u128)',
    `(${cairoList(cases.t35[0])}, ${cases.t35[1]})`
  ),
  cairoValue(
    'case_t14',
    'T_14: value i holds bytes (0x80 + 16 i + j) mod 256; then the expected node.',
    '(Array<u128>, u128)',
    `(${cairoList(cases.t14[0])}, ${cases.t14[1]})`
  ),
  cairoValue(
    'case_h_msg',
    'H_msg: the hash (P - 1), R, PK.seed, PK.root, then the 30 expected bytes.',
    '(felt252, u128, u128, u128, Array<u32>)',
    `(${cases.h_msg.slice(0, 4).join(', ')}, ${cairoList(cases.h_msg[4])})`
  ),
].join('\n');

const referenceFile = new URL('../tests/reference_data.cairo', import.meta.url);
const casesFile = new URL('../src/hash_cases.cairo', import.meta.url);
const jsonFile = new URL('./reference_data.json', import.meta.url);
writeFileSync(referenceFile, referenceCairo);
writeFileSync(casesFile, hashCasesCairo);
writeFileSync(jsonFile, `${JSON.stringify({ ...data, hash_cases: cases }, null, 2)}\n`);
console.log(`Written: ${referenceFile.pathname}`);
console.log(`Written: ${casesFile.pathname}`);
console.log(`Written: ${jsonFile.pathname}`);
