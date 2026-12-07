// A thin adapter around Bramble's SLH-DSA-BLAKE2s-128s signer (signer/slh_signer.py), run
// unmodified with `python3 -I`. This file holds no signing logic: it starts the Python signer,
// passes it a hash, and checks its answer.
//
// Bramble's signer keeps the secret key in a key file. Callers put that file in a fresh temporary
// folder (makeKeyFolder) and delete the folder when they end, error or not (removeKeyFolder, in a
// finally block). A signal (Ctrl-C, SIGTERM, SIGHUP) ends Node before its finally blocks: so
// makeKeyFolder also deletes the folder on these signals. The signer runs asynchronously, so that
// Node can handle a signal while Python signs.

import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Signer, hash, num } from 'starknet';

/** Bramble's commit whose signer this package uses (pull request 1059, research/pq-accounts/). */
export const BRAMBLE_COMMIT = '18fe190ef13b22e287363ffc1c9a18c5cc75e4ef';
/** SHA-256 of signer/slh_signer.py at BRAMBLE_COMMIT. */
export const SIGNER_SHA256 = 'c2148bb5f7821957908dfa37de23f4c5153f62720f4dd83b3e58bb54b3a410c8';
/** SHA-256 of scripts/slh_dsa_ref.py at BRAMBLE_COMMIT: the code that the signer imports. */
export const REFERENCE_SHA256 = 'b0284f25d0b3606ec4d55ad945fb04f2f97c650d1ed0b3e4bacd7bbb301ec8b6';

const PUBLIC_KEY_FELTS = 2;
const SIGNATURE_FELTS = 491;
const TWO_POW_128 = 1n << 128n;

function sha256(file) {
  return createHash('sha256').update(readFileSync(file)).digest('hex');
}

/**
 * Checks the two Python files of Bramble's signer against the pinned SHA-256 values.
 * `brambleDir` is the folder research/pq-accounts/ of a clone of Bramble at BRAMBLE_COMMIT.
 * Returns the path of signer/slh_signer.py. Throws if a file differs.
 */
export function checkBramble(brambleDir) {
  const signerPath = join(brambleDir, 'signer', 'slh_signer.py');
  const referencePath = join(brambleDir, 'scripts', 'slh_dsa_ref.py');
  if (sha256(signerPath) !== SIGNER_SHA256) {
    throw new Error(`${signerPath}: SHA-256 differs from Bramble's commit ${BRAMBLE_COMMIT}`);
  }
  if (sha256(referencePath) !== REFERENCE_SHA256) {
    throw new Error(`${referencePath}: SHA-256 differs from Bramble's commit ${BRAMBLE_COMMIT}`);
  }
  return signerPath;
}

// The Python signer that runs now, if any: a signal handler stops it.
let running = null;

// The signals that delete the key folder, and their numbers: exit code 128 + number.
const SIGNALS = { SIGHUP: 1, SIGINT: 2, SIGTERM: 15 };

/**
 * Creates a fresh temporary folder for key files. Only this user can read it (mode 0700). On
 * SIGINT (Ctrl-C), SIGTERM or SIGHUP, the process stops the running signer, deletes the folder
 * and exits with 128 + the signal number.
 */
export function makeKeyFolder() {
  const dir = mkdtempSync(join(tmpdir(), 'slh-keys-'));
  for (const [signal, number] of Object.entries(SIGNALS)) {
    process.once(signal, () => {
      running?.kill('SIGKILL');
      removeKeyFolder(dir);
      console.error(`${signal}: key folder removed: ${dir}`);
      process.exit(128 + number);
    });
  }
  return dir;
}

/** Deletes a key folder and everything in it. */
export function removeKeyFolder(dir) {
  rmSync(dir, { recursive: true, force: true });
}

// Runs the Python signer with `args`, and `input` on its stdin. Resolves to its JSON answer.
function runSigner(signerPath, args, input) {
  return new Promise((resolve, reject) => {
    const child = spawn('python3', ['-I', signerPath, ...args]);
    running = child;
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('error', (error) => {
      running = null;
      reject(error);
    });
    child.on('close', (status, signal) => {
      running = null;
      if (status !== 0) {
        reject(new Error(`Bramble's signer exited with ${status ?? signal}: ${stderr.trim()}`));
        return;
      }
      try {
        resolve(JSON.parse(stdout));
      } catch (error) {
        reject(error);
      }
    });
    // The child can die before it reads its input (a Ctrl-C reaches it too): writing then fails
    // with EPIPE. Its 'close' event already reports the failure, so this error is not thrown.
    child.stdin.on('error', () => {});
    child.stdin.end(input);
  });
}

// Checks that `values` holds `count` felts, each below 2^128. Returns them in hex.
function checkFelts(values, count, what) {
  if (!Array.isArray(values) || values.length !== count) {
    throw new Error(`${what}: ${count} felts expected`);
  }
  return values.map((value) => {
    const felt = BigInt(value);
    if (felt < 0n || felt >= TWO_POW_128) throw new Error(`${what}: a felt is not below 2^128`);
    return num.toHex(felt);
  });
}

/** Makes a key in `keyFile`, which must not exist yet. Resolves to the 2 public-key felts in hex. */
export async function keygen(signerPath, keyFile) {
  const answer = await runSigner(signerPath, ['keygen', '--key', keyFile], '');
  return checkFelts(answer.publicKey, PUBLIC_KEY_FELTS, 'public key');
}

/** Signs `hashValue`, a felt, with the key in `keyFile`. Resolves to the 491 felts in hex. */
export async function signHash(signerPath, keyFile, hashValue) {
  const request = {
    scheme: 'slh-dsa-blake2s-128s',
    action: 'sign-hash',
    payload: { hash: num.toHex(hashValue) },
  };
  const answer = await runSigner(signerPath, ['--key', keyFile], JSON.stringify(request));
  return checkFelts(answer.signature, SIGNATURE_FELTS, 'signature');
}

/**
 * A starknet.js signer for the accounts of this package. starknet.js computes every transaction
 * hash, then calls signRaw, which hands the hash to Bramble's signer. The Stark key that the
 * constructor of Signer makes is never used.
 */
export class SlhDsaSigner extends Signer {
  constructor(signerPath, keyFile, publicKey) {
    super();
    this.signerPath = signerPath;
    this.keyFile = keyFile;
    this.publicKey = publicKey;
  }

  /** The guid of the key, as in OZ's events: the Poseidon hash of its 2 felts. */
  async getPubKey() {
    return hash.computePoseidonHashOnElements(this.publicKey);
  }

  async signRaw(msgHash) {
    return signHash(this.signerPath, this.keyFile, msgHash);
  }
}
