// The bridge to the reference tool (scripts/reference_signer/): it builds the tool, starts it once,
// and sends it one request per line. The tool runs the SLH-BLAKE2s-128s code of the scheme's
// source, unmodified. Seeds travel only on the tool's stdin, never on a command line.

import { spawn, spawnSync } from 'node:child_process';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { Signer, hash, num } from 'starknet';

/** The commit of starknet-l1 whose `ledger_core` the tool runs (its Cargo.toml pins it). */
export const SCHEME_SOURCE_COMMIT = '3de81e730c7a78e5ec18a605cc8b45ff1ed952b2';

const TOOL_DIR = fileURLToPath(new URL('./reference_signer/', import.meta.url));
const TOOL_BINARY = fileURLToPath(
  new URL('./reference_signer/target/release/reference-signer', import.meta.url)
);
const TWO_POW_128 = 1n << 128n;
const PUBLIC_KEY_FELTS = 2;
const SIGNATURE_FELTS = 491;

/** Builds the tool. Throws if cargo fails. */
export function buildReferenceSigner() {
  const result = spawnSync('cargo', ['+1.96.0', 'build', '--release', '--locked'], {
    cwd: TOOL_DIR,
    stdio: 'inherit',
  });
  if (result.status !== 0) {
    throw new Error(`cargo build failed (${result.status ?? result.error})`);
  }
}

/**
 * Starts the tool. `request(line)` resolves to the body of an `ok` answer and rejects on `err`;
 * answers come back in the order of the requests. `close()` ends the tool.
 */
export function startReferenceSigner() {
  const child = spawn(TOOL_BINARY, [], { stdio: ['pipe', 'pipe', 'inherit'] });
  const waiting = [];
  const lines = createInterface({ input: child.stdout });
  lines.on('line', (line) => {
    const next = waiting.shift();
    if (next === undefined) return;
    if (line.startsWith('ok ')) next.resolve(line.slice(3));
    else next.reject(new Error(`reference signer: ${line}`));
  });
  child.on('exit', (status, signal) => {
    for (const next of waiting.splice(0)) {
      next.reject(new Error(`reference signer exited with ${status ?? signal}`));
    }
  });
  return {
    request(line) {
      return new Promise((resolve, reject) => {
        waiting.push({ resolve, reject });
        child.stdin.write(`${line}\n`);
      });
    },
    close() {
      child.stdin.end();
    },
  };
}

/** 16-byte chunks of a hex string, each read as a little-endian integer: `0x` felts. */
export function bytesToFelts(hex) {
  if (hex.length % 32 !== 0) throw new Error(`${hex.length / 2} bytes: not a multiple of 16`);
  const felts = [];
  for (let i = 0; i < hex.length; i += 32) {
    const littleEndian = hex.slice(i, i + 32).match(/../g).reverse().join('');
    felts.push(num.toHex(BigInt(`0x${littleEndian}`)));
  }
  return felts;
}

/** The inverse of bytesToFelts: each felt, below 2^128, as 16 little-endian bytes. */
export function feltsToBytes(felts) {
  return felts
    .map((felt) => {
      const value = BigInt(felt);
      if (value < 0n || value >= TWO_POW_128) throw new Error('a felt is not below 2^128');
      return value.toString(16).padStart(32, '0').match(/../g).reverse().join('');
    })
    .join('');
}

/** A felt as 32 big-endian bytes, in hex: the hash part of the signed message. */
export function hashBytes(felt) {
  return BigInt(felt).toString(16).padStart(64, '0');
}

/** Checks the count and the range of `felts`, and returns them. */
function checkFelts(felts, count, what) {
  if (felts.length !== count) throw new Error(`${what}: ${felts.length} felts, expected ${count}`);
  for (const felt of felts) {
    if (BigInt(felt) >= TWO_POW_128) throw new Error(`${what}: a felt is not below 2^128`);
  }
  return felts;
}

/** The public key of a 48-byte seed: PK.seed, PK.root. */
export async function publicKey(tool, seedHex) {
  return checkFelts(bytesToFelts(await tool.request(`pk ${seedHex}`)), PUBLIC_KEY_FELTS, 'pk');
}

/** The deterministic signature of `hash` (a felt): 491 felts. */
export async function sign(tool, seedHex, hash) {
  const body = await tool.request(`sign ${seedHex} ${hashBytes(hash)}`);
  return checkFelts(bytesToFelts(body), SIGNATURE_FELTS, 'signature');
}

/** The signature of `hash` with the 16-byte `optRandHex` as opt_rand. */
export async function signRandomized(tool, seedHex, hash, optRandHex) {
  const body = await tool.request(`sign-randomized ${seedHex} ${hashBytes(hash)} ${optRandHex}`);
  return checkFelts(bytesToFelts(body), SIGNATURE_FELTS, 'signature');
}

/** The signature of `hash` in the scheme source's own transaction context. */
export async function signForeign(tool, seedHex, hash) {
  const body = await tool.request(`sign-foreign ${seedHex} ${hashBytes(hash)}`);
  return checkFelts(bytesToFelts(body), SIGNATURE_FELTS, 'signature');
}

/** Whether `signature` is valid for `hash` under `publicKey`, in this account's context. */
export async function verify(tool, publicKey, hash, signature) {
  const line = `verify ${feltsToBytes(publicKey)} ${hashBytes(hash)} ${feltsToBytes(signature)}`;
  return (await tool.request(line)) === '1';
}

/** Whether `signature` is valid for `hash` under `publicKey`, in the source's own context. */
export async function verifyForeign(tool, publicKey, hash, signature) {
  const line = `verify-foreign ${feltsToBytes(publicKey)} ${hashBytes(hash)} ${feltsToBytes(signature)}`;
  return (await tool.request(line)) === '1';
}

/**
 * A starknet.js signer for the account of this package. starknet.js computes every transaction
 * hash, then calls signRaw, which hands the hash to the tool. The Stark key that the constructor
 * of Signer makes is never used.
 */
export class SlhBlake2s128sSigner extends Signer {
  constructor(tool, seedHex, publicKey) {
    super();
    this.tool = tool;
    this.seedHex = seedHex;
    this.publicKey = publicKey;
  }

  /** The guid of the key, as in OZ's events: the Poseidon hash of its 2 felts. */
  async getPubKey() {
    return hash.computePoseidonHashOnElements(this.publicKey);
  }

  async signRaw(msgHash) {
    return sign(this.tool, this.seedHex, msgHash);
  }
}
