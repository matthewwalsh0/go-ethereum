// EXPERIMENTAL. Entrypoint of the pq-devnet image: starts each chain selected with PQ_CHAINS at build time (frame, base,
// monad) from its snapshot with the deployed contracts, then a Frame Scan per chain, and checks them. An image built
// on this one can add checks by setting PQ_DEVNET_CHECKS to a module whose default export is called with
// { rpc, rpcs, tick } (rpc calls the frame chain, rpcs.<chain> each chain) and may return more lines for the Ready
// message, and start from its own chains by setting PQ_DEVNET_SNAPSHOT to a directory with a <chain>/ directory per
// chain (a directory with the id file directly in it is taken as the frame chain alone, as in older images).
//
// contracts.txt lists only the contracts deployed into the snapshot: the authenticators of the PQ algorithms not selected
// with PQ_ALGORITHMS at build time, or whose protocol verifier the geth build lacks, are absent. Monad has none.
//
// Env: PUBLIC_RPC_URL and PUBLIC_EXPLORER_URL (frame), PUBLIC_BASE_RPC_URL, PUBLIC_BASE_EXPLORER_URL,
// PUBLIC_MONAD_RPC_URL and PUBLIC_MONAD_EXPLORER_URL, the URLs printed for the host (default the standard ports).
import { spawn } from 'node:child_process';
import fs from 'node:fs';

const DATA = '/data';
const AUTHENTICATORS = ['LeanSPHINCSAuthenticator', 'MLDSA65Authenticator', 'SLHDSAAuthenticator'];
const CHAINS = {
  base: {
    authrpcPort: 8552,
    authenticators: AUTHENTICATORS,
    chainId: 84531337,
    explorerPort: 8781,
    genesis: 'genesis-base.json',
    name: 'Base PQ',
    p2pPort: 30304,
    publicExplorer: process.env.PUBLIC_BASE_EXPLORER_URL,
    publicRpc: process.env.PUBLIC_BASE_RPC_URL,
    rpcPort: 8546,
  },
  frame: {
    authrpcPort: 8551,
    authenticators: AUTHENTICATORS,
    chainId: 1337,
    explorerPort: 8780,
    genesis: 'genesis.json',
    name: 'Frame PQ',
    p2pPort: 30303,
    publicExplorer: process.env.PUBLIC_EXPLORER_URL,
    publicRpc: process.env.PUBLIC_RPC_URL,
    rpcPort: 8545,
  },
  monad: {
    authrpcPort: 8553,
    authenticators: [],
    chainId: 20143,
    explorerPort: 8782,
    genesis: 'genesis-monad.json',
    name: 'Monad PQ',
    p2pPort: 30305,
    publicExplorer: process.env.PUBLIC_MONAD_EXPLORER_URL,
    publicRpc: process.env.PUBLIC_MONAD_RPC_URL,
    rpcPort: 8547,
  },
};
const KEYSTORE = '0x813012Bd8D971928475235BBac6F0488c4A100AC';
const SELECTED = (process.env.PQ_CHAINS ?? 'frame').split(',').map((chain) => chain.trim()).filter(Boolean);
const SNAPSHOT = process.env.PQ_DEVNET_SNAPSHOT ?? '/snapshot';

const children = [];
let stopping = false;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const tick = (message) => console.log(`✓ ${message}`);

process.on('SIGINT', stop);
process.on('SIGTERM', stop);

try {
  await main();
} catch (error) {
  console.log(`✗ ${error.message}`);
  stop(1);
}

async function main() {
  for (const chain of SELECTED) {
    if (!CHAINS[chain]) throw new Error(`Unknown chain ${chain} in PQ_CHAINS`);
  }
  // Older single-chain snapshots and volumes keep the frame chain at the root.
  const legacySnapshot = fs.existsSync(`${SNAPSHOT}/id`);
  if (fs.existsSync(`${DATA}/geth/chaindata`)) {
    console.log(`! ${DATA} holds a devnet of an older single-chain image, ignored; reset the volume to remove it`);
  }

  const rpcs = {};
  const lines = [];
  for (const chain of SELECTED) {
    const config = CHAINS[chain];
    const snapshot = legacySnapshot && chain === 'frame' ? SNAPSHOT : `${SNAPSHOT}/${chain}`;
    const data = `${DATA}/${chain}`;
    const call = (method, params) => rpc(config.rpcPort, method, params);
    rpcs[chain] = call;

    const snapshotId = fs.readFileSync(`${snapshot}/id`, 'utf8');
    if (!fs.existsSync(`${data}/geth/chaindata`)) {
      fs.cpSync(snapshot, data, { recursive: true });
      tick(`${config.name}: new devnet created from the image`);
    } else if (fs.readFileSync(`${data}/id`, 'utf8') !== snapshotId) {
      console.log(`! ${config.name}: this devnet was created by an older image; reset it to use the new contracts`);
    }

    start(`${config.name}`, data, 'geth', 'bash', ['/pq-devnet/start.sh'], {
      AUTHRPC_PORT: String(config.authrpcPort),
      DATADIR: data,
      GENESIS: config.genesis,
      GETH: 'geth',
      HTTP_ADDR: '0.0.0.0',
      P2P_PORT: String(config.p2pPort),
      RPC_PORT: String(config.rpcPort),
    });
    await waitFor(config.name, async () => Number(await call('eth_chainId')) === config.chainId);
    tick(`${config.name}: devnet answering (chain ID ${config.chainId})`);
    // Receipts are only served once the transaction indexer has caught up with the chain.
    await waitFor(`${config.name} transaction index`, async () => {
      await call('eth_getTransactionReceipt', [`0x${'0'.repeat(64)}`]);
      return true;
    });
    tick(`${config.name}: blocks mined on demand (block ${Number(await call('eth_blockNumber'))})`);

    const contracts = new Map();
    for (const line of fs.readFileSync(`${data}/contracts.txt`, 'utf8').split('\n')) {
      const [name, address] = line.trim().split(/\s+/u);
      if (!name || !/^0x[0-9a-fA-F]{40}$/u.test(address ?? '')) continue;
      if ((await call('eth_getCode', [address, 'latest'])) === '0x') {
        throw new Error(`${config.name}: ${name} is not deployed at ${address}`);
      }
      contracts.set(name, address);
      tick(`${config.name}: ${name} deployed at ${address}`);
    }
    for (const name of config.authenticators.filter((name) => !contracts.has(name))) {
      console.log(`! ${config.name}: ${name} not deployed on this devnet, its algorithm is unsupported`);
    }

    const explorer = `http://127.0.0.1:${config.explorerPort}`;
    start(`${config.name} Frame Scan`, data, 'frame-scan', 'node', ['/frame-scan/server.mjs'], {
      HOST: '0.0.0.0',
      PORT: String(config.explorerPort),
      RPC: `http://127.0.0.1:${config.rpcPort}`,
    });
    await waitFor(`${config.name} Frame Scan`, async () => (await get(explorer, '/api/home')).chainId === config.chainId);
    tick(`${config.name}: Frame Scan serving the devnet`);
    const keystore = contracts.get('Keystore') ?? (chain === 'monad' ? null : KEYSTORE);
    if (keystore) {
      if (!(await get(explorer, `/api/address/${keystore}`)).code?.startsWith('0x6')) {
        throw new Error(`${config.name}: Frame Scan cannot read the Keystore contract`);
      }
      tick(`${config.name}: Frame Scan reads the contracts`);
    }

    const label = `${config.name}:`.padEnd(10);
    lines.push(
      `  ${label} RPC ${config.publicRpc ?? `http://127.0.0.1:${config.rpcPort}`} (chain ID ${config.chainId}), ` +
        `explorer ${config.publicExplorer ?? `http://127.0.0.1:${config.explorerPort}`}`,
    );
  }

  let more = '';
  if (process.env.PQ_DEVNET_CHECKS) {
    const { default: checks } = await import(process.env.PQ_DEVNET_CHECKS);
    more = (await checks({ rpc: rpcs.frame, rpcs, tick })) ?? '';
  }

  console.log(`
Ready
${lines.join('\n')}${more ? `\n${more}` : ''}`);
}

function start(name, dir, logName, command, args, env) {
  const path = `${dir}/${logName}.log`;
  const log = fs.openSync(path, 'a');
  const child = spawn(command, args, { env: { ...process.env, ...env }, stdio: ['ignore', log, log] });
  child.on('exit', (code) => {
    if (!stopping) {
      console.log(`✗ ${name} stopped (exit code ${code}), log: ${path}`);
      stop(1);
    }
  });
  children.push(child);
}

async function stop(code = 0) {
  if (stopping) return;
  stopping = true;
  for (const child of children.reverse()) {
    if (child.exitCode === null) {
      child.kill('SIGINT');
      await new Promise((resolve) => child.once('exit', resolve));
    }
  }
  process.exit(typeof code === 'number' ? code : 0);
}

async function waitFor(name, check) {
  for (let attempt = 0; attempt < 60; attempt++) {
    try {
      if (await check()) return;
    } catch {
      // Not ready yet.
    }
    await sleep(1000);
  }
  throw new Error(`${name} did not start`);
}

async function rpc(port, method, params = []) {
  const response = await fetch(`http://127.0.0.1:${port}`, {
    body: JSON.stringify({ id: 1, jsonrpc: '2.0', method, params }),
    headers: { 'content-type': 'application/json' },
    method: 'POST',
  });
  const { error, result } = await response.json();
  if (error) throw new Error(error.message);
  return result;
}

async function get(explorer, path) {
  return (await fetch(`${explorer}${path}`)).json();
}
