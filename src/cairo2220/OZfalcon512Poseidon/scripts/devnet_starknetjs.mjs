// Deploys and uses two Falcon-512 accounts on a local starknet-devnet, with the starknet.js signer
// as it is (accountType 's2morrow', 61-felt signatures): the account of this package, and
// S2morrow's account. Then it reads the validation gas in the transaction traces.
// Each account gets a fresh key, which stays in memory: these accounts serve this test only.
//
// Prereq: a running starknet-devnet (tested with 0.12.0), and `scarb --release build`.
// Run from the package directory: node scripts/devnet_starknetjs.mjs [S2morrow class directory]
// The directory holds falcon512s2morrowAccount.sierra.json and falcon512s2morrowAccount.casm.
// Default: /D/starknetFork/starknet.js/__mocks__/cairo/falcon512Account
// Environment: RPC (default http://127.0.0.1:5050/rpc).
// Output: one JSON line per class; transfer_fee is in fri (10^-18 STRK). Exit code 1 on any
// failure.

import { readFileSync } from 'node:fs';
import { Account, CallData, RpcProvider, cairo, hash, json, num } from 'starknet';
import { Falcon512Signer, falcon512 } from 'starknet/falcon';

const STARKNETJS = '11.10.8';
const RPC = process.env.RPC ?? 'http://127.0.0.1:5050/rpc';
const S2MORROW_DIR =
  process.argv[2] ?? '/D/starknetFork/starknet.js/__mocks__/cairo/falcon512Account';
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

const CLASSES = [
  {
    name: 'Falcon512PoseidonAccountUpgradeable',
    sierra: new URL(
      'oz_falcon512_poseidon_Falcon512PoseidonAccountUpgradeable.contract_class.json',
      RELEASE
    ),
    casm: new URL(
      'oz_falcon512_poseidon_Falcon512PoseidonAccountUpgradeable.compiled_contract_class.json',
      RELEASE
    ),
    // constructor(public_key: Array<felt252>): 29, then the 29 felts.
    constructorCalldata: (packed) => CallData.compile({ public_key: packed }),
  },
  {
    name: 'S2morrow FalconAccount',
    sierra: `${S2MORROW_DIR}/falcon512s2morrowAccount.sierra.json`,
    casm: `${S2MORROW_DIR}/falcon512s2morrowAccount.casm`,
    // constructor(pk_packed): the 29 felts, without a length.
    constructorCalldata: (packed) => CallData.compile(packed),
  },
];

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

  for (const item of CLASSES) {
    // 3. A fresh key, the address, the funds, DEPLOY_ACCOUNT, then a transfer.
    step = `key and address, ${item.name}`;
    const { secretKey } = falcon512.generateKeyPair();
    const signer = new Falcon512Signer(secretKey, { accountType: 's2morrow' });
    secretKey.fill(0); // The signer keeps its own copy.
    const packed = signer.getPackedPublicKey();
    const constructorCalldata = item.constructorCalldata(packed);
    const addressSalt = packed[0];
    const address = hash.calculateContractAddressFromHash(
      addressSalt,
      item.classHash,
      constructorCalldata,
      0
    );

    step = `devnet_mint, ${item.name}`;
    await devnet('devnet_mint', { address, amount: MINT_FRI, unit: 'FRI' });

    // The fee estimate must run the costly Falcon validation: skipValidate false.
    step = `DEPLOY_ACCOUNT, ${item.name}`;
    const account = new Account({ provider, address, signer });
    const deployed = await account.deployAccount(
      { classHash: item.classHash, constructorCalldata, addressSalt, contractAddress: address },
      { skipValidate: false }
    );
    await waitSuccess(provider, deployed.transaction_hash);

    step = `transfer, ${item.name}`;
    const transfer = await account.execute(
      {
        contractAddress: STRK,
        entrypoint: 'transfer',
        calldata: CallData.compile({
          recipient: payer.address,
          amount: cairo.uint256(TRANSFER_FRI),
        }),
      },
      { skipValidate: false }
    );
    const transferReceipt = await waitSuccess(provider, transfer.transaction_hash);

    // 4. The validation gas of both transactions, read in their traces.
    step = `traces, ${item.name}`;
    console.log(
      JSON.stringify({
        class: item.name,
        class_hash: item.classHash,
        deploy_validate_l2_gas: await validateL2Gas(provider, deployed.transaction_hash),
        transfer_validate_l2_gas: await validateL2Gas(provider, transfer.transaction_hash),
        transfer_fee: BigInt(transferReceipt.value.actual_fee.amount).toString(),
      })
    );
  }
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error(`Failed at step "${step}":`, error);
    process.exit(1);
  });
