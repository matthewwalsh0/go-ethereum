// EXPERIMENTAL. Entrypoint of the pq-devnet image: starts the devnet from the snapshot with the deployed contracts,
// then Frame Scan, and checks both. An image built on this one can add checks by setting PQ_DEVNET_CHECKS to a module
// whose default export is called with { rpc, tick } and may return more lines for the Ready message, and start from its own chain by setting PQ_DEVNET_SNAPSHOT.
//
// contracts.txt lists only the contracts deployed into the snapshot: the authenticators of the PQ algorithms not selected
// with PQ_ALGORITHMS at build time, or whose protocol verifier the geth build lacks, are absent.
//
// Env: PUBLIC_RPC_URL and PUBLIC_EXPLORER_URL, the URLs printed for the host (default the standard ports).
import { spawn } from 'node:child_process';
import fs from 'node:fs';

const DATA = '/data';
const EXPLORER = 'http://127.0.0.1:8780';
const AUTHENTICATORS = ['LeanSPHINCSAuthenticator', 'MLDSA44Authenticator', 'SLHDSAAuthenticator'];
const KEYSTORE = '0x813012Bd8D971928475235BBac6F0488c4A100AC';
const RPC = 'http://127.0.0.1:8545';
const SNAPSHOT = process.env.PQ_DEVNET_SNAPSHOT ?? '/snapshot';
const PUBLIC_EXPLORER_URL = process.env.PUBLIC_EXPLORER_URL ?? 'http://127.0.0.1:8780';
const PUBLIC_RPC_URL = process.env.PUBLIC_RPC_URL ?? 'http://127.0.0.1:8545';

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
  const snapshotId = fs.readFileSync(`${SNAPSHOT}/id`, 'utf8');
  if (!fs.existsSync(`${DATA}/geth/chaindata`)) {
    fs.cpSync(SNAPSHOT, DATA, { recursive: true });
    tick('New devnet created from the image');
  } else if (fs.readFileSync(`${DATA}/id`, 'utf8') !== snapshotId) {
    console.log('! This devnet was created by an older image; reset it to use the new contracts');
  }

  start('Devnet', 'bash', ['/pq-devnet/start.sh'], {
    DATADIR: DATA,
    GETH: 'geth',
    HTTP_ADDR: '0.0.0.0',
    RPC_PORT: '8545',
  });
  await waitFor('Devnet', async () => (await rpc('eth_chainId')) === '0x539');
  tick('Devnet answering (chain ID 1337)');
  const block = Number(await rpc('eth_blockNumber'));
  await waitFor('New blocks', async () => Number(await rpc('eth_blockNumber')) > block);
  tick(`New blocks every second (block ${Number(await rpc('eth_blockNumber'))})`);

  const contracts = new Map();
  for (const line of fs.readFileSync(`${DATA}/contracts.txt`, 'utf8').split('\n')) {
    const [name, address] = line.trim().split(/\s+/u);
    if (!name || !/^0x[0-9a-fA-F]{40}$/u.test(address ?? '')) continue;
    if ((await rpc('eth_getCode', [address, 'latest'])) === '0x') {
      throw new Error(`${name} is not deployed at ${address}`);
    }
    contracts.set(name, address);
    tick(`${name} deployed at ${address}`);
  }
  for (const name of AUTHENTICATORS.filter((name) => !contracts.has(name))) {
    console.log(`! ${name} not deployed on this devnet, its algorithm is unsupported`);
  }

  start('Frame Scan', 'node', ['/frame-scan/server.mjs'], { HOST: '0.0.0.0', PORT: '8780', RPC });
  await waitFor('Frame Scan', async () => (await get('/api/home')).chainId === 1337);
  tick('Frame Scan serving the devnet');
  if (!(await get(`/api/address/${contracts.get('Keystore') ?? KEYSTORE}`)).code?.startsWith('0x6')) {
    throw new Error('Frame Scan cannot read the Keystore contract');
  }
  tick('Frame Scan reads the contracts');

  let more = '';
  if (process.env.PQ_DEVNET_CHECKS) {
    const { default: checks } = await import(process.env.PQ_DEVNET_CHECKS);
    more = (await checks({ rpc, tick })) ?? '';
  }

  console.log(`
Ready
  RPC:       ${PUBLIC_RPC_URL} (chain ID 1337)
  Explorer:  ${PUBLIC_EXPLORER_URL}${more ? `\n${more}` : ''}`);
}

function start(name, command, args, env) {
  const log = fs.openSync(`${DATA}/${name.toLowerCase().replace(' ', '-')}.log`, 'a');
  const child = spawn(command, args, { env: { ...process.env, ...env }, stdio: ['ignore', log, log] });
  child.on('exit', (code) => {
    if (!stopping) {
      console.log(`✗ ${name} stopped (exit code ${code}), log: ${DATA}/${name.toLowerCase().replace(' ', '-')}.log`);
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

async function rpc(method, params = []) {
  const response = await fetch(RPC, {
    body: JSON.stringify({ id: 1, jsonrpc: '2.0', method, params }),
    headers: { 'content-type': 'application/json' },
    method: 'POST',
  });
  const { error, result } = await response.json();
  if (error) throw new Error(error.message);
  return result;
}

async function get(path) {
  return (await fetch(`${EXPLORER}${path}`)).json();
}
