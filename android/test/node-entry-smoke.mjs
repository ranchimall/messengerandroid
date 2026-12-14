#!/usr/bin/env node

/**
 * Local smoke test for the Android Node entry point.
 *
 * It does not run Android: it builds a temporary project with symlinks to the
 * real p2p runtime, starts `main.js` exactly as nodejs-mobile would, and checks
 * the HTTP app server plus the WebSocket bridge. Run from the repo:
 *
 *   node android/test/node-entry-smoke.mjs
 */

import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(scriptDir, '..', '..');
const p2pDir = path.join(repoRoot, 'p2p');
const appDir = path.join(repoRoot, 'app');
const sourceMain = path.join(repoRoot, 'android', 'nodejs-project', 'main.js');

const requireP2P = createRequire(path.join(p2pDir, 'package.json'));
const WebSocket = requireP2P('ws');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'peercloud-android-'));
const projectDir = path.join(tmp, 'nodejs-project');
const filesDir = path.join(tmp, 'files');
fs.mkdirSync(projectDir, { recursive: true });
fs.mkdirSync(filesDir, { recursive: true });

for (const name of ['engine.js', 'identity.js', 'flo-lib.js', 'bridge-server.js', 'serve.js', 'config.json', 'package.json']) {
  fs.symlinkSync(path.join(p2pDir, name), path.join(projectDir, name));
}
fs.symlinkSync(path.join(p2pDir, 'public'), path.join(projectDir, 'public'), 'dir');
fs.symlinkSync(path.join(p2pDir, 'node_modules'), path.join(projectDir, 'node_modules'), 'dir');
fs.symlinkSync(appDir, path.join(projectDir, 'app'), 'dir');
fs.copyFileSync(sourceMain, path.join(projectDir, 'main.js'));

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      server.close(() => resolve(port));
    });
  });
}

async function waitFor(url, timeoutMs) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    try {
      const res = await fetch(url);
      if (res.ok) return res;
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 150));
  }
  return null;
}

let child;
let logs = '';

try {
  const appPort = await freePort();
  const meshPort = await freePort();

  child = spawn(process.execPath, [path.join(projectDir, 'main.js'), filesDir], {
    env: {
      ...process.env,
      RM_APP_PORT: String(appPort),
      MESH_PORT: String(meshPort)
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });

  child.stdout.on('data', (d) => { logs += d.toString(); });
  child.stderr.on('data', (d) => { logs += d.toString(); });

  const status = await waitFor(`http://127.0.0.1:${appPort}/__p2p/status`, 20000);
  if (!status) throw new Error('app server did not become ready');

  const body = await status.json();
  if (String(body.meshPort) !== String(meshPort)) throw new Error(`unexpected mesh port in status: ${JSON.stringify(body)}`);

  const index = await fetch(`http://127.0.0.1:${appPort}/index.html?p2p=1`);
  const html = await index.text();
  if (!html.includes('__p2p/messenger-adapter.js')) throw new Error('adapter was not injected into index.html');
  if (!html.includes(`data-port="${meshPort}"`)) throw new Error('adapter data-port is wrong');

  await new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${meshPort}`);
    const timer = setTimeout(() => { ws.terminate(); reject(new Error('bridge websocket did not open')); }, 5000);
    ws.on('open', () => {
      clearTimeout(timer);
      ws.close();
      resolve();
    });
    ws.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });

  console.log('PASS: node entry serves the app and opens the bridge');
  console.log(`      app port ${appPort}, bridge port ${meshPort}`);
} catch (err) {
  console.error('FAIL:', err.message);
  if (logs) console.error(logs);
  process.exitCode = 1;
} finally {
  if (child && child.exitCode === null) {
    child.kill('SIGTERM');
    await new Promise((r) => { child.once('exit', r); setTimeout(r, 1000); });
  }
  fs.rmSync(tmp, { recursive: true, force: true });
}
