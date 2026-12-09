// Deploys and uses the SLH-BLAKE2s-128s account of this package on a local starknet-devnet. The
// account gets a fresh key A: DEPLOY_ACCOUNT, then a transfer of 1 STRK. It then changes its key
// to a fresh key B (set_public_key with B's acceptance) and makes one more transfer, signed by B.
// Then the script reads the validation gas in the transaction traces.
// Copied from the OZslhdsaBlake2s package, then adapted: one class, and the reference tool as the
// signer.
//
// The signer is the reference tool (scripts/reference_signer/), which runs the scheme's source
// code unmodified. The seeds of A and B are fresh random bytes, kept in memory and sent only on
// the tool's stdin: these accounts serve this test only. Each transaction is signed twice (fee
// estimate, then sending).
//
// Prereq: a running starknet-devnet (tested with 0.12.0), and `scarb --release build`.
// Run from the package directory: node scripts/devnet_starknetjs.mjs
// Environment: RPC (default http://127.0.0.1:5050/rpc).
// Output: one JSON line; transfer_fee is in fri (10^-18 STRK). Exit code 1 on any failure.

import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Account, CallData, RpcProvider, cairo, hash, json, num } from 'starknet';
import { acceptHash } from './oz_hashes.mjs';
import {
  SlhBlake2s128sSigner,
  buildReferenceSigner,
  publicKey,
  sign,
  startReferenceSigner,
} from './reference_signer.mjs';

const STARKNETJS = '11.10.8';
const RPC = process.env.RPC ?? 'http://127.0.0.1:5050/rpc';
const RELEASE = new URL('../target/release/', import.meta.url);
// STRK has the same address on devnet, Sepolia and Mainnet.
const STRK = '0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d';
const MINT_FRI = 100 * 10 ** 18; // 100 STRK. 10^20 is exact as a JavaScript number.
const TRANSFER_FRI = 10n ** 18n; // 1 STRK
const CLASS_NAME = 'SlhBlake2s128sAccountUpgradeable';
const SIERRA = new URL(`oz_slh_blake2s_128s_${CLASS_NAME}.contract_class.json`, RELEASE);
const CASM = new URL(`oz_slh_blake2s_128s_${CLASS_NAME}.compiled_contract_class.json`, RELEASE);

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
  // 1. The provider, and the first predeployed account of the devnet as the payer.
  step = 'connect to the devnet';
  const provider = new RpcProvider({ nodeUrl: RPC });
  const [predeployed] = await devnet('devnet_getPredeployedAccounts', {});
  const payer = new Account({
    provider,
    address: predeployed.address,
    signer: predeployed.private_key,
  });

  // 2. Declare the class, unless a previous run did.
  step = `declare ${CLASS_NAME}`;
  const declared = await payer.declareIfNot({
    contract: readCompiled(SIERRA),
    casm: readCompiled(CASM),
  });
  if (declared.transaction_hash) {
    await waitSuccess(provider, declared.transaction_hash);
  }
  const classHash = num.toHex(declared.class_hash);

  // 3. The reference tool, and fresh seeds kept in memory.
  step = 'build the reference tool';
  buildReferenceSigner();
  const tool = startReferenceSigner();
  let result;
  try {
    step = 'key A';
    const seedA = randomBytes(48).toString('hex');
    const publicKeyA = await publicKey(tool, seedA);
    const constructorCalldata = CallData.compile({ public_key: publicKeyA });
    const addressSalt = publicKeyA[0];

    // 4. The address, the funds, DEPLOY_ACCOUNT, then a transfer, all with key A.
    step = 'address';
    const address = hash.calculateContractAddressFromHash(
      addressSalt,
      classHash,
      constructorCalldata,
      0
    );

    step = 'devnet_mint';
    await devnet('devnet_mint', { address, amount: MINT_FRI, unit: 'FRI' });

    // The fee estimate must run the costly SLH-DSA validation: skipValidate false.
    step = 'DEPLOY_ACCOUNT';
    const account = new Account({
      provider,
      address,
      signer: new SlhBlake2s128sSigner(tool, seedA, publicKeyA),
    });
    const deployed = await account.deployAccount(
      { classHash, constructorCalldata, addressSalt, contractAddress: address },
      { skipValidate: false }
    );
    await waitSuccess(provider, deployed.transaction_hash);

    step = 'transfer';
    const transfer = await transferStrk(provider, account, payer.address);

    // 5. Key B accepts the account at `address`, whose current key is A. Key A signs the
    // set_public_key transaction; key B signs the next transfer.
    step = 'key B';
    const seedB = randomBytes(48).toString('hex');
    const publicKeyB = await publicKey(tool, seedB);
    const acceptance = await sign(tool, seedB, acceptHash(address, publicKeyA));

    step = 'set_public_key';
    const keyChange = await account.execute(
      {
        contractAddress: address,
        entrypoint: 'set_public_key',
        calldata: CallData.compile({ new_public_key: publicKeyB, signature: acceptance }),
      },
      { skipValidate: false }
    );
    await waitSuccess(provider, keyChange.transaction_hash);

    step = 'transfer with key B';
    const accountB = new Account({
      provider,
      address,
      signer: new SlhBlake2s128sSigner(tool, seedB, publicKeyB),
    });
    const transferB = await transferStrk(provider, accountB, payer.address);

    // 6. The validation gas of each transaction, read in its trace.
    step = 'traces';
    result = {
      class: CLASS_NAME,
      class_hash: classHash,
      deploy_validate_l2_gas: await validateL2Gas(provider, deployed.transaction_hash),
      transfer_validate_l2_gas: await validateL2Gas(provider, transfer.transactionHash),
      transfer_fee: BigInt(transfer.receipt.value.actual_fee.amount).toString(),
      key_change_validate_l2_gas: await validateL2Gas(provider, keyChange.transaction_hash),
      transfer_b_validate_l2_gas: await validateL2Gas(provider, transferB.transactionHash),
    };
  } finally {
    tool.close();
  }
  console.log(JSON.stringify(result));
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error(`Failed at step "${step}":`, error);
    process.exit(1);
  });
