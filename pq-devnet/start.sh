#!/usr/bin/env bash
# EXPERIMENTAL. Runs a local single-node hegota-devnet-0 dev chain for the MetaMask post-quantum accounts proof of
# concept: chain ID 1337, blocks mined on demand when transactions arrive, Amsterdam and Bogota from genesis, with the
# ML-DSA-65 (0x81a4) and SLH-DSA-SHA2-128s (0x81a5) protocol verifiers next to the EIP-8141 ones, and the PQ verifiers
# as callable precompiles (0x91a3-0x91a5, pqMode "frame"). The genesis funds
# 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 (Foundry test key 0) and includes the system contracts of geth --dev,
# among them the deterministic CREATE2 deployer, the EIP-8141 expiry verifier and the EIP-8483 predeploys.
# Builds geth first when run from a checkout.
#
# GENESIS selects another chain: genesis-base.json emulates Base (chain ID 84531337, Base transactions of type
# 0x79) and genesis-monad.json emulates Monad (chain ID 20143, type 0x40 transactions). Both run up to Amsterdam,
# without Bogota. Run each chain with its own DATADIR and ports.
#
# Usage: pq-devnet/start.sh [--reset]
# Env: GENESIS (default genesis.json), RPC_PORT (default 8545), P2P_PORT (default 30303),
#      AUTHRPC_PORT (default 8551), HTTP_ADDR (default 127.0.0.1), DATADIR (default pq-devnet/data),
#      GETH (default build/bin/geth in this checkout), BLOCK_PERIOD (seconds between blocks, default 0: mine on
#      demand, without empty blocks)
set -euo pipefail
cd "$(dirname "$0")"

GENESIS=${GENESIS:-genesis.json}
RPC_PORT=${RPC_PORT:-8545}
P2P_PORT=${P2P_PORT:-30303}
AUTHRPC_PORT=${AUTHRPC_PORT:-8551}
HTTP_ADDR=${HTTP_ADDR:-127.0.0.1}
DATADIR=${DATADIR:-data}
GETH=${GETH:-../build/bin/geth}
BLOCK_PERIOD=${BLOCK_PERIOD:-0}
CHAIN_ID=$(sed -n 's/^ *"chainId": *\([0-9]*\).*/\1/p' "$GENESIS" | head -n 1)

command -v "$GETH" > /dev/null || (cd .. && go build -o build/bin/geth ./cmd/geth)
[[ "${1:-}" == "--reset" ]] && rm -rf "$DATADIR"
[[ -d "$DATADIR/geth/chaindata" ]] || "$GETH" --datadir "$DATADIR" init "$GENESIS"

exec "$GETH" --dev --dev.period "$BLOCK_PERIOD" --dev.gaslimit 60000000 --datadir "$DATADIR" --networkid "$CHAIN_ID" \
  --nodiscover --maxpeers 0 --port "$P2P_PORT" --authrpc.port "$AUTHRPC_PORT" --ipcdisable \
  --http --http.addr "$HTTP_ADDR" --http.port "$RPC_PORT" --http.api eth,net,web3,debug,txpool \
  --http.corsdomain '*' --http.vhosts '*' --verbosity 3
