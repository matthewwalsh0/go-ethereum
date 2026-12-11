# syntax=docker/dockerfile:1
# EXPERIMENTAL. The local devnet for the MetaMask post-quantum accounts proof of concept: geth hegota-devnet-0 with the
# PQ protocol verifiers, the PQ contracts of the delegation framework already deployed, and the Frame Scan explorer.
#
# Build from the root of this repository:
#   docker build -f pq-devnet/Dockerfile -t pq-devnet .
# To use local checkouts rather than the GitHub branches, add --build-context delegation-framework=<path> or
# --build-context frame-scan=<path>.
#
# Run:
#   docker run --rm -p 127.0.0.1:8545:8545 -p 127.0.0.1:8780:8780 -v pq-devnet:/data pq-devnet
# The RPC is on port 8545 and Frame Scan on 8780. The chain is kept in /data.

FROM scratch AS delegation-framework
ADD https://github.com/MetaMask/delegation-framework.git#poc-post-quantum /

FROM scratch AS frame-scan
ADD https://github.com/matthewwalsh0/frame-scan.git#main /

# Builds geth for this machine, to deploy the contracts, and for the target platform.
FROM --platform=$BUILDPLATFORM golang:1.27 AS geth
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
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
COPY pq-devnet/start.sh pq-devnet/genesis.json /pq-devnet/
COPY --from=delegation-framework / /delegation-framework
WORKDIR /delegation-framework
RUN <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
GETH=geth DATADIR=/snapshot /pq-devnet/start.sh > /tmp/geth.log 2>&1 &
geth=$!
for _ in $(seq 1 60); do cast chain-id > /dev/null 2>&1 && break; sleep 1; done
bash script/pq/deploy-pq-devnet.sh 2> /tmp/contracts.txt || { cat /tmp/contracts.txt /tmp/geth.log; exit 1; }
cat /tmp/contracts.txt
kill -INT $geth
wait $geth || true
cp /tmp/contracts.txt /snapshot/contracts.txt
cat /proc/sys/kernel/random/uuid > /snapshot/id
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
COPY pq-devnet/start.sh pq-devnet/genesis.json pq-devnet/entrypoint.mjs /pq-devnet/
VOLUME /data
EXPOSE 8545 8780
ENTRYPOINT ["node", "/pq-devnet/entrypoint.mjs"]
