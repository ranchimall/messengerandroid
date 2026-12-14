'use strict';

/**
 * bridge-server.js — local WebSocket bridge between the browser page and the
 * P2P engine.
 *
 * The page never loads a Holepunch library. It opens ws://127.0.0.1 and speaks
 * a small JSON protocol. One engine per FLO identity is kept in memory, so
 * several tabs share one outbox.
 *
 * Protocol (client -> server)
 *   {op:'hello', floID, pubKey}          -> {op:'challenge', coreKey}
 *   {op:'authorize', sig}                -> {op:'ready', coreKey}
 *   {op:'join', peers:[floID]}           -> {op:'joined'}
 *   {op:'send', to, text, clientId}      -> {op:'sent'}
 *   {op:'read', id}
 *   {op:'history', limit}                -> {op:'history', entries}
 *
 * Server -> client events: message, delivered, read, peer, error.
 */

const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const { P2PEngine } = require('./engine');
const { sessionStatement, isPubKey } = require('./identity');
const { loadFloCrypto } = require('./flo-lib');

const PORT = Number(process.env.MESH_PORT || 8787);
const HOST = process.env.MESH_HOST || '127.0.0.1';
const DATA_ROOT = process.env.MESH_DATA || path.join(__dirname, 'mesh-data');

/** floID -> { engine, clients:Set<WebSocket> } */
const registry = new Map();

/** floID -> Promise<slot>, so concurrent hellos share one engine. */
const pending = new Map();

/** floID -> Promise<void>, an engine that is still shutting down. */
const closing = new Map();

/** Lifecycle counters, exported so tests can assert one live engine. */
const stats = { created: 0, closed: 0 };

/**
 * Arrival order for records pushed to the browser, shared by every tab of an
 * identity. Group history is keyed by this instead of the sender's clock, so a
 * "removed you" record that arrives last is displayed last even when the
 * sender's device clock is behind. Time-based, so it keeps increasing across a
 * bridge restart.
 */
let recordOrder = Date.now() * 1000;
let recordOrderCounter = 0;
function nextRecordOrder() {
  recordOrderCounter = (recordOrderCounter + 1) % 1000;
  const now = Date.now() * 1000 + recordOrderCounter;
  recordOrder = now > recordOrder ? now : recordOrder + 1;
  return String(recordOrder);
}

const floCrypto = loadFloCrypto();

/**
 * Failure injection for manual testing: MESH_FAIL_SENDS=always fails every
 * direct send; MESH_FAIL_SENDS=2 fails the next two. Off unless set, so it can
 * never affect a normal run.
 */
const failSends = String(process.env.MESH_FAIL_SENDS || '').trim();
let failsRemaining = failSends === 'always' ? Infinity : Number(failSends) || 0;

function failureInjected() {
  if (!failSends || failsRemaining <= 0) return false;

  failsRemaining -= 1;
  log(`injected send failure (${failSends === 'always' ? 'always' : failSends + ' total'})`);
  return true;
}

function log(...args) {
  console.log('[bridge]', ...args);
}

function dataDirFor(floID) {
  return path.join(DATA_ROOT, floID.replace(/[^A-Za-z0-9._-]/g, '_'));
}

/**
 * Validate an identity claim before it is used to pick an engine or a storage
 * directory. The address must be the one derived from the presented key, which
 * also guarantees it is a well-formed base58 address and therefore a safe
 * directory name.
 */
function assertIdentityClaim(floID, pubKey) {
  if (typeof floID !== 'string' || !floID) throw new Error('floID is required');
  if (!isPubKey(pubKey)) throw new Error('public key is malformed');

  let derived;
  try {
    derived = floCrypto.getFloID(pubKey);
  } catch {
    derived = null;
  }

  if (derived !== floID) throw new Error('public key does not match the claimed FLO ID');
}

function send(ws, payload) {
  if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(payload));
}

function broadcast(floID, payload) {
  const slot = registry.get(floID);
  if (!slot) return;
  for (const client of slot.clients) send(client, payload);
}

async function engineFor(floID, pubKey) {
  assertIdentityClaim(floID, pubKey);

  const existing = registry.get(floID);
  if (existing) {
    if (existing.engine.pubKey !== pubKey) {
      throw new Error('public key does not match the running engine');
    }
    return existing.engine;
  }

  // If the previous engine for this identity is still closing, wait for it.
  // Otherwise the new Corestore would open the same directory mid-shutdown.
  const shutdown = closing.get(floID);
  if (shutdown) await shutdown;

  // Two tabs can send `hello` in the same tick. The pending map means the
  // second caller awaits the first engine instead of opening a second store on
  // the same directory.
  let inflight = pending.get(floID);

  if (!inflight) {
    inflight = createEngine(floID, pubKey);
    pending.set(floID, inflight);
    inflight.then(
      () => pending.delete(floID),
      () => pending.delete(floID)
    );
  }

  const slot = await inflight;

  if (slot.engine.pubKey !== pubKey) {
    throw new Error('public key does not match the running engine');
  }

  return slot.engine;
}

async function createEngine(floID, pubKey) {
  // Storage peers this client may use, from config.json ("relays") or env.
  let relayKeys = null;
  try {
    const cfg = JSON.parse(fs.readFileSync(path.join(__dirname, 'config.json'), 'utf8'));
    if (Array.isArray(cfg.relays)) relayKeys = cfg.relays;
  } catch { /* no config, no relays */ }

  const engine = new P2PEngine({ floID, pubKey, dataDir: dataDirFor(floID), relayKeys });

  engine.on('log', ({ event, ...rest }) => {
    const detail = Object.keys(rest).length ? JSON.stringify(rest) : '';
    log(`${floID.slice(0, 8)}… ${event} ${detail}`);
  });

  // Opaque records: the bridge forwards the box and never decodes it. Only the
  // client with the matching private key can tell what it is.
  engine.on('record', (r) => broadcast(floID, {
    op: 'record',
    from: r.from,
    seq: r.seq,
    kind: r.kind,
    box: r.box,
    pubKey: r.pubKey || null,
    // Shared arrival order: every tab of this identity must use the same key
    // for the same record, and later arrivals must sort later.
    order: nextRecordOrder()
  }));

  engine.on('sent', (s) => broadcast(floID, {
    op: 'sent',
    seq: s.seq,
    to: s.to,
    clientId: s.clientId,
    // The sender's own group echo must use the same clock as incoming records,
    // so a local message cannot jump ahead of a later "removed you" record.
    order: nextRecordOrder()
  }));

  engine.on('peer', (p) => broadcast(floID, {
    op: 'peer', floID: p.floID, connected: p.connected, pubKey: p.pubKey || null
  }));

  await engine.start();
  stats.created++;

  const slot = { engine, clients: new Set() };
  registry.set(floID, slot);
  return slot;
}

async function release(floID, ws) {
  const slot = registry.get(floID);
  if (!slot) return;

  slot.clients.delete(ws);
  if (slot.clients.size !== 0) return;

  registry.delete(floID);

  // Record the shutdown before awaiting it. A reconnect arriving mid-close
  // then waits here instead of opening a second Corestore on the same
  // directory while the first one is still releasing its files.
  const shutdown = (async () => {
    try {
      await slot.engine.close();
      stats.closed++;
      log(`${floID.slice(0, 8)}… engine closed (no clients)`);
    } finally {
      if (closing.get(floID) === shutdown) closing.delete(floID);
    }
  })();

  closing.set(floID, shutdown);
  await shutdown;
}

const wss = new WebSocketServer({ host: HOST, port: PORT });

wss.on('listening', () => log(`listening on ws://${HOST}:${PORT}`));

wss.on('connection', (ws) => {
  ws.isAlive = true;
  ws.session = { floID: null, engine: null, authorized: false };

  ws.on('pong', () => { ws.isAlive = true; });
  ws.on('error', (err) => log('socket error', err.message));

  ws.on('message', async (raw) => {
    let msg;
    try {
      msg = JSON.parse(raw.toString());
    } catch {
      return send(ws, { op: 'error', message: 'invalid JSON' });
    }

    try {
      await handle(ws, msg);
    } catch (err) {
      log('op failed', msg && msg.op, err.message);
      send(ws, { op: 'error', message: err.message, clientId: msg && msg.clientId });
    }
  });

  ws.on('close', () => {
    if (ws.session.floID) release(ws.session.floID, ws);
  });
});

async function handle(ws, msg) {
  const session = ws.session;

  switch (msg.op) {
    case 'hello': {
      if (session.floID) throw new Error('already initialised');

      const { floID, pubKey } = msg;
      if (!floID || !pubKey) throw new Error('floID and pubKey are required');

      const engine = await engineFor(floID, pubKey);

      session.floID = floID;
      session.engine = engine;

      // Registered at hello, not at authorize, so an unauthenticated tab still
      // keeps the engine alive while it completes the handshake.
      const slot = registry.get(floID);
      if (slot && slot.engine === engine) slot.clients.add(ws);

      // Every socket proves key ownership, including extra tabs on an engine
      // that is already online. The nonce makes the signature socket-specific,
      // so a captured one cannot be replayed onto another connection.
      session.nonce = crypto.randomBytes(16).toString('hex');

      send(ws, {
        op: 'challenge',
        floID,
        coreKey: engine.coreKey,
        nonce: session.nonce,
        sessionStatement: sessionStatement(engine.coreKey, session.nonce),
        statement: engine.bindingStatement(),
        // Informational only: both signatures are required either way.
        engineOnline: engine.online
      });
      return;
    }

    case 'authorize': {
      if (!session.engine) throw new Error('send hello first');
      if (!session.nonce) throw new Error('no challenge in flight');

      // 1. this socket controls the FLO key for this connection
      if (!session.engine.verifySessionSignature(msg.sessionSig, session.nonce)) {
        throw new Error('session signature rejected');
      }

      // 2. the FLO key authorises this Hypercore key — checked on every
      // session, including extra tabs on an engine that is already online.
      if (!msg.sig) throw new Error('binding signature required');
      if (!session.engine.verifyBindingSignature(msg.sig)) {
        throw new Error('binding signature rejected');
      }

      if (!session.engine.online) await session.engine.bind(msg.sig);

      session.nonce = null;
      session.authorized = true;

      // The engine must still be the one this session was opened against.
      const slot = registry.get(session.floID);
      if (!slot || slot.engine !== session.engine) {
        throw new Error('engine was released during the handshake; please reconnect');
      }

      send(ws, { op: 'ready', floID: session.floID, coreKey: session.engine.coreKey });
      return;
    }

    case 'join': {
      ready(session);
      const peers = Array.isArray(msg.peers) ? msg.peers : [];
      for (const peer of peers) {
        if (typeof peer === 'string' && peer) await session.engine.joinPeer(peer);
      }
      send(ws, { op: 'joined', count: peers.length });
      return;
    }

    case 'send': {
      ready(session);
      if (failureInjected()) {
        throw new Error('injected P2P send failure');
      }
      await session.engine.send(msg.to, msg.box, { clientId: msg.clientId });
      send(ws, {
        op: 'sent',
        to: msg.to,
        clientId: msg.clientId || null
      });
      return;
    }

    case 'ack':
    case 'read': {
      ready(session);
      await session.engine.appendRecord(msg.op, msg.box, { clientId: msg.clientId });
      send(ws, { op: `${msg.op}-stored`, clientId: msg.clientId || null });
      return;
    }

    case 'history': {
      ready(session);
      const entries = await session.engine.history(Number(msg.limit) || 200);
      send(ws, { op: 'history', entries });
      return;
    }

    case 'diag': {
      ready(session);
      const engine = session.engine;
      const dht = engine.swarm && engine.swarm.dht;

      send(ws, {
        op: 'diag',
        online: !!engine.online,
        coreKey: engine.coreKey,
        joined: Array.from(engine.joined || []),
        peers: Array.from((engine.peers && engine.peers.keys()) || []),
        // If nodes is 0 the machine cannot reach the public DHT at all.
        dhtNodes: dht && dht.nodes ? dht.nodes.size : 0,
        bootstrapped: !!(dht && dht.bootstrapped),
        relayKeys: Array.from(engine.relayKeys || [])
      });
      return;
    }

    case 'ping':
      return send(ws, { op: 'pong' });

    default:
      throw new Error(`unknown op: ${msg.op}`);
  }
}

function ready(session) {
  if (!session.authorized) throw new Error('not authorized');
}

// Drop dead sockets so idle engines can be released.
const heartbeat = setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws.isAlive) {
      ws.terminate();
      continue;
    }
    ws.isAlive = false;
    ws.ping();
  }
}, 30000);

heartbeat.unref();

async function shutdown() {
  log('shutting down');
  clearInterval(heartbeat);
  for (const [, slot] of registry) await slot.engine.close();
  registry.clear();
  wss.close();
  process.exit(0);
}

process.once('SIGINT', shutdown);
process.once('SIGTERM', shutdown);

module.exports = { wss, registry, stats };
