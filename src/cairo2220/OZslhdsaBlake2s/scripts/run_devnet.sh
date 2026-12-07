#!/usr/bin/env bash
# End-to-end check of the two account classes on a local Starknet Devnet: declare each class,
# deploy one account through the UDC with key A of scripts/reference_data.json, then check
# get_public_key and is_valid_signature with read-only calls.
# Copied from the OZfalcon512Poseidon package; changes: PACKAGE, CLASSES, and the sizes of the
# SLH-DSA key (2 felts) and signature (491 felts).
# Prereq: a running starknet-devnet (tested with 0.12.0); this script never starts one.
# The secret key of key A was deleted with its temporary folder after the generation: this
# account cannot send transactions (scripts/devnet_starknetjs.mjs makes fresh keys for that).
#
# Usage: scripts/run_devnet.sh        (env override: RPC, default http://127.0.0.1:5050)
# Exit: 0 when every check passes, 1 otherwise.
set -euo pipefail
cd "$(dirname "$0")/.."   # -> package root (src/cairo2220/OZslhdsaBlake2s)

RPC="${RPC:-http://127.0.0.1:5050}"
ACCT_FILE="accounts.json"
DATA="scripts/reference_data.json"
PACKAGE="oz_slh_dsa_blake2s"
CLASSES=(SlhDsaBlake2sAccountUpgradeable SlhDsaBlake2sReferenceAccountUpgradeable)
VALIDATED="0x56414c4944" # 'VALID' = starknet::VALIDATED

# The release profile, as everywhere in this package.
SNCAST=(sncast --scarb-profile release --accounts-file "$ACCT_FILE" --account devnet0)

rpc() { # rpc <method> <json-params> -> prints the JSON-RPC response
  curl -s -X POST "$RPC/rpc" -H "Content-Type: application/json" \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}"
}

# Lowercase hex without leading zeros, for comparisons (reads stdin, one value per line).
norm() { tr 'A-F' 'a-f' | sed -E 's/^0x0*([0-9a-f])/0x\1/'; }

failures=0
check() { # check <label> <actual> <expected>
  if [ "$2" = "$3" ]; then
    echo "  OK   $1"
  else
    echo "  FAIL $1: got '$2', expected '$3'"
    failures=$((failures + 1))
  fi
}

# sncast --json prints several JSON lines; keep the JSON ones as one array. sncast exits non-zero
# on errors (e.g. "already declared"): callers read the JSON `error` field instead.
sncast_json() {
  { "${SNCAST[@]}" --json "$@" 2>&1 || true; } | jq -R 'fromjson? // empty' | jq -s '.'
}

call_raw() { # call_raw <address> <function> [calldata...] -> raw response felts, space-separated
  local address=$1 function=$2
  shift 2
  local args=()
  [ "$#" -gt 0 ] && args=(--calldata "$@")
  sncast_json call --url "$RPC/rpc" --contract-address "$address" --function "$function" "${args[@]}" \
    | jq -r 'map(select(.response_raw)) | .[0].response_raw // []
             | map(ascii_downcase | sub("^0x0*(?<d>[0-9a-f])"; "0x\(.d)")) | join(" ")'
}

mapfile -t KEY < <(jq -r '.public_key_a[]' "$DATA")
mapfile -t SIG < <(jq -r '.signature_a[]' "$DATA")
MSG=$(jq -r '.msg // empty' "$DATA")
OTHER_MSG=$(jq -r '.msg_plus_one // empty' "$DATA")
if [ "${#KEY[@]}" -ne 2 ] || [ "${#SIG[@]}" -ne 491 ] || [ -z "$MSG" ] || [ -z "$OTHER_MSG" ]; then
  echo "Unexpected reference data: key ${#KEY[@]}, signature ${#SIG[@]}, msg '$MSG'," \
    "msg + 1 '$OTHER_MSG'" >&2
  exit 1
fi
EXPECTED_KEY="0x2 $(printf '%s\n' "${KEY[@]}" | norm | tr '\n' ' ')"
EXPECTED_KEY=${EXPECTED_KEY% }

echo "==> Building release artifacts"
build_log=$(mktemp)
trap 'rm -f "$build_log"' EXIT
scarb --release build > "$build_log" 2>&1 || { cat "$build_log"; exit 1; }

echo "==> Importing the first pre-deployed Devnet account as 'devnet0'"
read -r ADDR PK < <(rpc devnet_getPredeployedAccounts '{}' \
  | jq -r '.result[0] | "\(.address) \(.private_key)"')
rm -f "$ACCT_FILE"
"${SNCAST[@]}" account import --url "$RPC/rpc" \
  --name devnet0 --address "$ADDR" --private-key "$PK" --type oz --silent

for class in "${CLASSES[@]}"; do
  echo "==> $class"
  expected_hash=$(starkli class-hash "target/release/${PACKAGE}_${class}.contract_class.json" | norm)

  # Declare, or recognise a class declared by a previous run.
  declared=$(sncast_json declare --url "$RPC/rpc" --contract-name "$class")
  class_hash=$(jq -r 'map(select(.class_hash)) | .[0].class_hash // empty' <<<"$declared" | norm)
  if [ -n "$class_hash" ]; then
    tx_hash=$(jq -r 'map(select(.transaction_hash)) | .[0].transaction_hash // empty' <<<"$declared")
    compiled_hash=$(rpc starknet_getTransactionByHash "{\"transaction_hash\":\"$tx_hash\"}" \
      | jq -r '.result.compiled_class_hash // "unknown"')
  elif jq -e 'map(select(.error)) | .[0].error // "" | test("already declared"; "i")' \
      <<<"$declared" >/dev/null; then
    class_hash=$expected_hash
    compiled_hash="(already declared by a previous run)"
  else
    echo "  FAIL declare: $(jq -c '.' <<<"$declared")"
    failures=$((failures + 1))
    continue
  fi
  check "declared class hash = release artifact class hash" "$class_hash" "$expected_hash"
  echo "  class hash:          $class_hash"
  echo "  compiled class hash: $compiled_hash"

  # Deploy through the UDC; constructor(public_key: Array<felt252>) -> 2 followed by the key.
  address=$(sncast_json deploy --url "$RPC/rpc" --class-hash "$class_hash" \
      --constructor-calldata 2 "${KEY[@]}" \
    | jq -r 'map(select(.contract_address)) | .[0].contract_address // empty')
  if [ -z "$address" ]; then
    echo "  FAIL deploy"
    failures=$((failures + 1))
    continue
  fi
  echo "  account address:     $address"

  check "get_public_key = 0x2 (2), then key A" "$(call_raw "$address" get_public_key)" \
    "$EXPECTED_KEY"
  check "is_valid_signature(msg, 491-felt signature) = VALIDATED" \
    "$(call_raw "$address" is_valid_signature "$MSG" 491 "${SIG[@]}" | norm)" "$VALIDATED"
  check "is_valid_signature(msg, 492 felts: the signature, then 0) = 0" \
    "$(call_raw "$address" is_valid_signature "$MSG" 492 "${SIG[@]}" 0 | norm)" "0x0"
  check "is_valid_signature(msg + 1, same signature) = 0" \
    "$(call_raw "$address" is_valid_signature "$OTHER_MSG" 491 "${SIG[@]}" | norm)" "0x0"
done

if [ "$failures" -ne 0 ]; then
  echo "==> $failures check(s) failed"
  exit 1
fi
echo "==> All checks passed"
