# syntax=docker/dockerfile:1
# EXPERIMENTAL. The local devnet for the MetaMask post-quantum accounts proof of concept: geth hegota-devnet-0 with the
# PQ protocol verifiers, the PQ contracts of the delegation framework already deployed, and the Frame Scan explorer.
#
# Build from the root of this repository:
#   docker build -f pq-devnet/Dockerfile -t pq-devnet .
# To use local checkouts rather than the GitHub branches, add --build-context delegation-framework=<path> or
# --build-context frame-scan=<path>. To build geth from another checkout (e.g. a pure upstream hegota-devnet-0 worktree)
# while keeping these pq-devnet files, add --build-context geth-src=<path>.
# PQ_ALGORITHMS selects the PQ algorithms whose authenticators are deployed, e.g. --build-arg PQ_ALGORITHMS=leanSPHINCS
# (default leanSPHINCS,ML-DSA-65,SLH-DSA-SHA2-128s); contracts.txt lists only the deployed contracts.
# PQ_CHAINS selects the chains (default frame,base,monad): frame is the hegota devnet (chain ID 1337), base emulates
# Base with EIP-8130 transactions (84531337) and monad emulates Monad with type 0x40 transactions (20143). Use
# --build-arg PQ_CHAINS=frame with a geth-src that lacks the Base and Monad modes.
#
# Run:
#   docker run --rm -p 127.0.0.1:8545-8547:8545-8547 -p 127.0.0.1:8780-8782:8780-8782 -v pq-devnet:/data pq-devnet
# The RPCs are on ports 8545 (frame), 8546 (base) and 8547 (monad), each with Frame Scan on 8780, 8781 and 8782.
# Each chain is kept in /data/<chain>, from the snapshot in /snapshot/<chain> with its id and contracts.txt.

FROM scratch AS delegation-framework
ADD https://github.com/MetaMask/delegation-framework.git#poc-post-quantum /

FROM scratch AS frame-scan
ADD https://github.com/matthewwalsh0/frame-scan.git#main /

# The geth source, this repository unless overridden.
FROM scratch AS geth-src
COPY . /

# Builds geth for this machine, to deploy the contracts, and for the target platform.
FROM --platform=$BUILDPLATFORM golang:1.27 AS geth
WORKDIR /src
COPY --from=geth-src /go.mod /go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY --from=geth-src / .
ARG TARGETOS TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -ldflags '-s -w' -o /out/native/geth ./cmd/geth && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -ldflags '-s -w' -o /out/target/geth ./cmd/geth

# Starts the devnet, deploys the contracts and keeps the chain data as the snapshot that every new chain starts from.
FROM --platform=$BUILDPLATFORM ghcr.io/foundry-rs/foundry:v1.5.1 AS contracts
USER root
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl python3 && \
    rm -rf /var/lib/apt/lists/*
COPY --from=geth /out/native/geth /usr/local/bin/geth
COPY pq-devnet/start.sh pq-devnet/genesis*.json /pq-devnet/
COPY --from=delegation-framework / /delegation-framework
WORKDIR /delegation-framework
ARG PQ_ALGORITHMS=leanSPHINCS,ML-DSA-65,SLH-DSA-SHA2-128s
ARG PQ_CHAINS=frame,base,monad
RUN <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
for chain in ${PQ_CHAINS//,/ }; do
  case $chain in
    frame) genesis=genesis.json rpc=8545 p2p=30303 authrpc=8551 deploy=script/pq/deploy-pq-devnet.sh ;;
    base) genesis=genesis-base.json rpc=8546 p2p=30304 authrpc=8552 deploy=script/pq/deploy-pq-base-devnet.sh ;;
    monad) genesis=genesis-monad.json rpc=8547 p2p=30305 authrpc=8553 deploy= ;;
    *) echo "Unknown chain $chain in PQ_CHAINS" >&2; exit 1 ;;
  esac
  BLOCK_PERIOD=1 GETH=geth GENESIS=$genesis DATADIR=/snapshot/$chain RPC_PORT=$rpc P2P_PORT=$p2p AUTHRPC_PORT=$authrpc \
    /pq-devnet/start.sh > /tmp/geth-$chain.log 2>&1 &
  geth=$!
  for _ in $(seq 1 60); do cast chain-id --rpc-url http://127.0.0.1:$rpc > /dev/null 2>&1 && break; sleep 1; done
  # Mine past genesis so the transaction index is ready when the devnet starts mining on demand: until the first
  # block is indexed, geth answers receipt requests with "transaction indexing is in progress".
  for _ in $(seq 1 60); do (( $(cast block-number --rpc-url http://127.0.0.1:$rpc) > 0 )) && break; sleep 1; done
  : > /tmp/deploy-$chain.log
  if [[ -n "$deploy" ]]; then
    RPC=http://127.0.0.1:$rpc PQ_ALGORITHMS="$PQ_ALGORITHMS" bash $deploy 2> /tmp/deploy-$chain.log ||
      { cat /tmp/deploy-$chain.log /tmp/geth-$chain.log; exit 1; }
    cat /tmp/deploy-$chain.log
  fi
  # Only the "<name> <address>" lines; other messages, such as skipped algorithms, stay in the build log.
  grep -E '^[A-Za-z0-9_.-]+ 0x[0-9a-fA-F]{40}$' /tmp/deploy-$chain.log > /tmp/contracts-$chain.txt || true
  kill -INT $geth
  wait $geth || true
  cp /tmp/contracts-$chain.txt /snapshot/$chain/contracts.txt
  cat /proc/sys/kernel/random/uuid > /snapshot/$chain/id
done
EOF

FROM node:24-alpine AS explorer
COPY --from=frame-scan / /frame-scan
RUN cd /frame-scan && rm -rf node_modules && npm ci --omit=dev

# Only Node.js itself, without npm, Yarn and Corepack.
FROM alpine:3.25
RUN apk add --no-cache bash libgcc libstdc++
COPY --from=explorer /usr/local/bin/node /usr/local/bin/node
COPY --from=geth /out/target/geth /usr/local/bin/geth
COPY --from=explorer /frame-scan /frame-scan
COPY --from=contracts /snapshot /snapshot
COPY pq-devnet/start.sh pq-devnet/genesis*.json pq-devnet/entrypoint.mjs /pq-devnet/
# The algorithms and chains selected at build time, for images built on this one.
ARG PQ_ALGORITHMS=leanSPHINCS,ML-DSA-65,SLH-DSA-SHA2-128s
ARG PQ_CHAINS=frame,base,monad
ENV PQ_ALGORITHMS=$PQ_ALGORITHMS PQ_CHAINS=$PQ_CHAINS
VOLUME /data
EXPOSE 8545-8547 8780-8782
ENTRYPOINT ["node", "/pq-devnet/entrypoint.mjs"]
