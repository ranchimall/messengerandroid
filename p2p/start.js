'use strict';

/**
 * start.js — one process for the whole desktop app.
 *
 * Starts the P2P bridge and the static app server, then opens the default
 * browser at the P2P URL. No terminal, no second window, no npm.
 *
 *   node start.js            normal launch
 *   node start.js --no-open  start servers only (tests, debugging)
 *   node start.js --port 8091
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');

const args = process.argv.slice(2);
const noOpen = args.includes('--no-open');

// Written so the user (and Stop.vbs) can close the app without Task Manager.
const PID_FILE = path.join(__dirname, '..', '.pid');

function argValue(name, fallback) {
  const i = args.indexOf(name);
  return i !== -1 && args[i + 1] ? args[i + 1] : fallback;
}

const APP_PORT = Number(argValue('--port', process.env.RM_APP_PORT || 8090));
const MESH_PORT = Number(argValue('--mesh-port', process.env.MESH_PORT || 8787));

process.env.RM_APP_PORT = String(APP_PORT);
process.env.MESH_PORT = String(MESH_PORT);
process.env.RM_APP_ROOT = process.env.RM_APP_ROOT || path.join(__dirname, '..', 'app');

const URL = `http://127.0.0.1:${APP_PORT}/?p2p=1`;

// Write our own log instead of relying on a shell redirect. That keeps the
// launcher free of .cmd files, which Windows blocks with a second warning.
const LOG_FILE = path.join(__dirname, '..', 'app.log');
let logStream = null;

try {
  logStream = fs.createWriteStream(LOG_FILE, { flags: 'a' });
} catch { /* logging is best effort */ }

for (const level of ['log', 'info', 'warn', 'error']) {
  const original = console[level].bind(console);
  console[level] = (...args) => {
    original(...args);
    try {
      logStream.write(args.map((a) => (typeof a === 'string' ? a : JSON.stringify(a))).join(' ') + '\n');
    } catch { /* ignore */ }
  };
}

function log(...a) {
  console.log('[app]', ...a);
}

function ping(port) {
  return new Promise((resolve) => {
    const req = http.get({ host: '127.0.0.1', port, path: '/__p2p/status', timeout: 800 }, (res) => {
      res.resume();
      resolve(res.statusCode === 200);
    });
    req.on('error', () => resolve(false));
    req.on('timeout', () => { req.destroy(); resolve(false); });
  });
}

/**
 * Open the default browser, best effort.
 *
 * `spawn` reports failure asynchronously, so success can only be claimed from
 * the child's 'spawn' event. Anything else and we simply tell the user the URL
 * instead of pretending it worked.
 */
function openBrowser(url) {
  const candidates = process.platform === 'win32'
    ? [['explorer.exe', [url]], ['cmd', ['/c', 'start', '', url]]]
    : process.platform === 'darwin'
      ? [['open', [url]]]
      : [['xdg-open', [url]]];

  let index = 0;

  const attempt = () => {
    if (index >= candidates.length) {
      log('could not open a browser automatically. Open this URL manually:');
      log(URL);
      return false;
    }

    const [cmd, cmdArgs] = candidates[index++];

    try {
      const child = spawn(cmd, cmdArgs, { detached: true, stdio: 'ignore' });
      child.once('spawn', () => log('browser opened via', cmd));
      child.once('error', (err) => {
        log(`${cmd} failed:`, err.message);
        attempt();
      });
      child.unref();
      return true;
    } catch (err) {
      log(`${cmd} failed:`, err.message);
      return attempt();
    }
  };

  return attempt();
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitForApp(timeoutMs = 20000) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (await ping(APP_PORT)) return true;
    await sleep(200);
  }
  return false;
}

async function main() {
  // Already running? Just bring the window back.
  if (await ping(APP_PORT)) {
    log(`already running on ${APP_PORT}`);
    if (!noOpen) openBrowser(URL);
    return;
  }

  log(`starting bridge on ws://127.0.0.1:${MESH_PORT}`);
  log(`serving app on ${URL}`);

  try {
    require('./bridge-server');
    require('./serve');
  } catch (err) {
    console.error('[app] failed to start:', err.message);
    console.error('[app] is another copy already using these ports?');
    process.exit(1);
  }

  const up = await waitForApp();
  if (!up) {
    console.error('[app] servers did not come up in time');
    process.exit(1);
  }

  log('ready');
  try { fs.writeFileSync(PID_FILE, String(process.pid)); } catch { /* best effort */ }
  if (!noOpen) openBrowser(URL);
}

function shutdown() {
  log('shutting down');
  try { fs.unlinkSync(PID_FILE); } catch { /* already gone */ }
  process.exit(0);
}

process.once('SIGINT', shutdown);
process.once('SIGTERM', shutdown);

// Also clean up when the server exits itself (the /__p2p/quit route).
process.once('exit', () => {
  try { fs.unlinkSync(PID_FILE); } catch { /* already gone */ }
});

main().catch((err) => {
  console.error('[app] fatal:', err && err.message ? err.message : err);
  process.exit(1);
});
