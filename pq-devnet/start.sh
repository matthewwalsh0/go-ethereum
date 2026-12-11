#!/usr/bin/env bash
# EXPERIMENTAL. Runs a local single-node hegota-devnet-0 dev chain for the MetaMask post-quantum accounts proof of
# concept: chain ID 1337, a block every second, Amsterdam and Bogota from genesis, with the ML-DSA-44 (0x81a4) and
# SLH-DSA-SHA2-128s (0x81a5) protocol verifiers next to the EIP-8141 ones. The genesis funds
# 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 (Foundry test key 0) and includes the system contracts of geth --dev,
# among them the deterministic CREATE2 deployer, the EIP-8141 expiry verifier and the EIP-8483 predeploys.
# Builds geth first when run from a checkout.
#
# Usage: pq-devnet/start.sh [--reset]
# Env: RPC_PORT (default 8545), HTTP_ADDR (default 127.0.0.1), DATADIR (default pq-devnet/data),
#      GETH (default build/bin/geth in this checkout)
set -euo pipefail
cd "$(dirname "$0")"

RPC_PORT=${RPC_PORT:-8545}
HTTP_ADDR=${HTTP_ADDR:-127.0.0.1}
DATADIR=${DATADIR:-data}
GETH=${GETH:-../build/bin/geth}

command -v "$GETH" > /dev/null || (cd .. && go build -o build/bin/geth ./cmd/geth)
[[ "${1:-}" == "--reset" ]] && rm -rf "$DATADIR"
[[ -d "$DATADIR/geth/chaindata" ]] || "$GETH" --datadir "$DATADIR" init genesis.json

exec "$GETH" --dev --dev.period 1 --dev.gaslimit 60000000 --datadir "$DATADIR" \
  --http --http.addr "$HTTP_ADDR" --http.port "$RPC_PORT" --http.api eth,net,web3,debug,txpool \
  --http.corsdomain '*' --http.vhosts '*' --verbosity 3
