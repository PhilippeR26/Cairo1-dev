// Deploys and uses the two SLH-DSA-BLAKE2s-128s accounts of this package on a local
// starknet-devnet: the optimized class and the reference class (Bramble's verifier). Each class
// gets an account with a fresh key A: DEPLOY_ACCOUNT, then a transfer of 1 STRK. The optimized
// class then changes its key to a fresh key B (set_public_key with B's acceptance) and makes one
// more transfer, signed by B. Then the script reads the validation gas in the transaction traces.
// Copied from the OZfalcon512Poseidon package, then adapted: the classes, the signer, the key
// change.
//
// The signer is Bramble's, unmodified (scripts/slh_signer.mjs runs it with `python3 -I`). Its key
// files live in a fresh temporary folder, deleted at the end, error or not: these accounts serve
// this test only. Each transaction is signed twice (fee estimate, then sending), and one
// signature takes a few seconds: the script runs for a few minutes.
//
// Prereq: a running starknet-devnet (tested with 0.12.0), and `scarb --release build`.
// Run from the package directory, with the folder research/pq-accounts/ of a clone of Bramble at
// commit 18fe190:
//   node scripts/devnet_starknetjs.mjs <bramble>/research/pq-accounts
// Environment: RPC (default http://127.0.0.1:5050/rpc).
// Output: one JSON line per class; transfer_fee is in fri (10^-18 STRK). Exit code 1 on any
// failure.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { Account, CallData, RpcProvider, cairo, hash, json, num } from 'starknet';
import { acceptHash } from './oz_hashes.mjs';
import {
  SlhDsaSigner,
  checkBramble,
  keygen,
  makeKeyFolder,
  removeKeyFolder,
  signHash,
} from './slh_signer.mjs';

const STARKNETJS = '11.10.8';
const RPC = process.env.RPC ?? 'http://127.0.0.1:5050/rpc';
const BRAMBLE_DIR = process.argv[2];
if (BRAMBLE_DIR === undefined) {
  throw new Error('usage: node scripts/devnet_starknetjs.mjs <bramble>/research/pq-accounts');
}
const RELEASE = new URL('../target/release/', import.meta.url);
// STRK has the same address on devnet, Sepolia and Mainnet.
const STRK = '0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d';
const MINT_FRI = 100 * 10 ** 18; // 100 STRK. 10^20 is exact as a JavaScript number.
const TRANSFER_FRI = 10n ** 18n; // 1 STRK

// The installed version must be the one that the header of the output names.
const installed = JSON.parse(
  readFileSync(new URL('./node_modules/starknet/package.json', import.meta.url), 'utf8')
).version;
if (installed !== STARKNETJS) {
  throw new Error(`starknet.js ${STARKNETJS} expected, ${installed} installed`);
}

// The step in progress, for the error message.
let step = 'start';

// Calls a devnet_* method of the JSON-RPC endpoint.
async function devnet(method, params) {
  const response = await fetch(RPC, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  const body = await response.json();
  if (body.error) {
    throw new Error(`${method}: ${JSON.stringify(body.error)}`);
  }
  return body.result;
}

// json.parse of starknet.js keeps the big numbers of the compiled files.
function readCompiled(path) {
  return json.parse(readFileSync(path).toString('ascii'));
}

// Waits for a transaction. Throws when it did not succeed: waitForTransaction does not.
async function waitSuccess(provider, transactionHash) {
  const receipt = await provider.waitForTransaction(transactionHash);
  if (!receipt.isSuccess()) {
    throw new Error(`transaction ${transactionHash}: ${JSON.stringify(receipt.value)}`);
  }
  return receipt;
}

// L2 gas of the validation (__validate__ or __validate_deploy__), read in the trace.
async function validateL2Gas(provider, transactionHash) {
  const trace = await provider.getTransactionTrace(transactionHash);
  return Number(trace.validate_invocation.execution_resources.l2_gas);
}

// Both classes take constructor(public_key: Array<felt252>): 2, then the 2 felts of the key.
// keyChange: the optimized class also changes its key, then makes a transfer with the new key.
const CLASSES = [
  {
    name: 'SlhDsaBlake2sAccountUpgradeable',
    sierra: new URL('oz_slh_dsa_blake2s_SlhDsaBlake2sAccountUpgradeable.contract_class.json', RELEASE),
    casm: new URL(
      'oz_slh_dsa_blake2s_SlhDsaBlake2sAccountUpgradeable.compiled_contract_class.json',
      RELEASE
    ),
    keyChange: true,
  },
  {
    name: 'SlhDsaBlake2sReferenceAccountUpgradeable',
    sierra: new URL(
      'oz_slh_dsa_blake2s_SlhDsaBlake2sReferenceAccountUpgradeable.contract_class.json',
      RELEASE
    ),
    casm: new URL(
      'oz_slh_dsa_blake2s_SlhDsaBlake2sReferenceAccountUpgradeable.compiled_contract_class.json',
      RELEASE
    ),
    keyChange: false,
  },
];

// Sends 1 STRK from `account` to `recipient` and waits for success. The fee estimate must run the
// costly SLH-DSA validation: skipValidate false. Returns the hash and the receipt.
async function transferStrk(provider, account, recipient) {
  const transfer = await account.execute(
    {
      contractAddress: STRK,
      entrypoint: 'transfer',
      calldata: CallData.compile({ recipient, amount: cairo.uint256(TRANSFER_FRI) }),
    },
    { skipValidate: false }
  );
  const receipt = await waitSuccess(provider, transfer.transaction_hash);
  return { transactionHash: transfer.transaction_hash, receipt };
}

async function main() {
  // 0. Bramble's signer: its files must match the pinned SHA-256 values before any key is made.
  step = "check Bramble's signer";
  const signerPath = checkBramble(BRAMBLE_DIR);

  // 1. The provider, and the first predeployed account of the devnet as the payer.
  step = 'connect to the devnet';
  const provider = new RpcProvider({ nodeUrl: RPC });
  const [predeployed] = await devnet('devnet_getPredeployedAccounts', {});
  const payer = new Account({
    provider,
    address: predeployed.address,
    signer: predeployed.private_key,
  });

  // 2. Declare both classes, unless a previous run did.
  for (const item of CLASSES) {
    step = `declare ${item.name}`;
    const declared = await payer.declareIfNot({
      contract: readCompiled(item.sierra),
      casm: readCompiled(item.casm),
    });
    if (declared.transaction_hash) {
      await waitSuccess(provider, declared.transaction_hash);
    }
    item.classHash = num.toHex(declared.class_hash);
  }

  // 3. Fresh keys in a temporary folder, deleted at the end, error or not.
  const keyFolder = makeKeyFolder();
  const results = [];
  try {
    step = 'keygen A';
    const keyFileA = join(keyFolder, 'a.key');
    const publicKeyA = await keygen(signerPath, keyFileA);
    const constructorCalldata = CallData.compile({ public_key: publicKeyA });
    const addressSalt = publicKeyA[0];

    for (const item of CLASSES) {
      // The address, the funds, DEPLOY_ACCOUNT, then a transfer, all with key A.
      step = `address, ${item.name}`;
      const address = hash.calculateContractAddressFromHash(
        addressSalt,
        item.classHash,
        constructorCalldata,
        0
      );

      step = `devnet_mint, ${item.name}`;
      await devnet('devnet_mint', { address, amount: MINT_FRI, unit: 'FRI' });

      // The fee estimate must run the costly SLH-DSA validation: skipValidate false.
      step = `DEPLOY_ACCOUNT, ${item.name}`;
      const account = new Account({
        provider,
        address,
        signer: new SlhDsaSigner(signerPath, keyFileA, publicKeyA),
      });
      const deployed = await account.deployAccount(
        { classHash: item.classHash, constructorCalldata, addressSalt, contractAddress: address },
        { skipValidate: false }
      );
      await waitSuccess(provider, deployed.transaction_hash);

      step = `transfer, ${item.name}`;
      const transfer = await transferStrk(provider, account, payer.address);

      // 6. The validation gas of each transaction, read in its trace.
      step = `traces, ${item.name}`;
      const result = {
        class: item.name,
        class_hash: item.classHash,
        deploy_validate_l2_gas: await validateL2Gas(provider, deployed.transaction_hash),
        transfer_validate_l2_gas: await validateL2Gas(provider, transfer.transactionHash),
        transfer_fee: BigInt(transfer.receipt.value.actual_fee.amount).toString(),
      };

      if (item.keyChange) {
        // 4. Key B accepts the account at `address`, whose current key is A. Key A signs the
        // set_public_key transaction; key B signs the next transfer.
        step = `keygen B, ${item.name}`;
        const keyFileB = join(keyFolder, 'b.key');
        const publicKeyB = await keygen(signerPath, keyFileB);
        const acceptance = await signHash(signerPath, keyFileB, acceptHash(address, publicKeyA));

        step = `set_public_key, ${item.name}`;
        const keyChange = await account.execute(
          {
            contractAddress: address,
            entrypoint: 'set_public_key',
            calldata: CallData.compile({ new_public_key: publicKeyB, signature: acceptance }),
          },
          { skipValidate: false }
        );
        await waitSuccess(provider, keyChange.transaction_hash);

        step = `transfer with key B, ${item.name}`;
        const accountB = new Account({
          provider,
          address,
          signer: new SlhDsaSigner(signerPath, keyFileB, publicKeyB),
        });
        const transferB = await transferStrk(provider, accountB, payer.address);

        step = `traces of the key change, ${item.name}`;
        result.key_change_validate_l2_gas = await validateL2Gas(provider, keyChange.transaction_hash);
        result.transfer_b_validate_l2_gas = await validateL2Gas(provider, transferB.transactionHash);
      }
      results.push(result);
    }
  } finally {
    // 5. The key files go, error or not.
    removeKeyFolder(keyFolder);
  }

  for (const result of results) {
    console.log(JSON.stringify(result));
  }
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error(`Failed at step "${step}":`, error);
    process.exit(1);
  });
