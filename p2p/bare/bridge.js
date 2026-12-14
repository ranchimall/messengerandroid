'use strict'

/**
 * Bare-side bridge: the same JSON protocol as p2p/bridge-server.js, but the
 * transport is newline-delimited JSON over Bare.IPC. Kotlin's WebSocket server
 * forwards browser frames to this IPC and back.
 *
 * One WebView client is assumed; multiple tabs share the engine and receive all
 * events.
 */

const path = require('bare-path')
const b4a = require('b4a')
const crypto = require('bare-crypto')

const { P2PEngine } = require('./engine')
const { sessionStatement, isPubKey } = require('./identity')
const { loadFloCrypto } = require('./flo-lib-bare')

const DATA_ROOT = Bare.argv[0] || '.'
const floCrypto = loadFloCrypto()

const registry = new Map()
const pending = new Map()
const closing = new Map()
const stats = { created: 0, closed: 0 }

const session = {
  floID: null,
  engine: null,
  nonce: null,
  authorized: false
}

let recordOrder = Date.now() * 1000
let recordOrderCounter = 0
function nextRecordOrder() {
  recordOrderCounter = (recordOrderCounter + 1) % 1000
  const now = Date.now() * 1000 + recordOrderCounter
  recordOrder = now > recordOrder ? now : recordOrder + 1
  return String(recordOrder)
}

function log(...args) {
  console.log('[bridge]', ...args)
}

function send(payload) {
  try {
    Bare.IPC.write(JSON.stringify(payload) + '\n')
  } catch (err) {
    log('send failed', err.message)
  }
}

function dataDirFor(floID) {
  return path.join(DATA_ROOT, 'mesh-data', floID.replace(/[^A-Za-z0-9._-]/g, '_'))
}

function assertIdentityClaim(floID, pubKey) {
  if (typeof floID !== 'string' || !floID) throw new Error('floID is required')
  if (!isPubKey(pubKey)) throw new Error('public key is malformed')

  let derived
  try {
    derived = floCrypto.getFloID(pubKey)
  } catch {
    derived = null
  }

  if (derived !== floID) throw new Error('public key does not match the claimed FLO ID')
}

async function engineFor(floID, pubKey) {
  assertIdentityClaim(floID, pubKey)

  const existing = registry.get(floID)
  if (existing) {
    if (existing.engine.pubKey !== pubKey) {
      throw new Error('public key does not match the running engine')
    }
    return existing.engine
  }

  const shutdown = closing.get(floID)
  if (shutdown) await shutdown

  let inflight = pending.get(floID)
  if (!inflight) {
    inflight = createEngine(floID, pubKey)
    pending.set(floID, inflight)
    inflight.then(
      () => pending.delete(floID),
      () => pending.delete(floID)
    )
  }

  const slot = await inflight
  if (slot.engine.pubKey !== pubKey) {
    throw new Error('public key does not match the running engine')
  }
  return slot.engine
}

async function createEngine(floID, pubKey) {
  const engine = new P2PEngine({ floID, pubKey, dataDir: dataDirFor(floID) })

  engine.on('log', ({ event, ...rest }) => {
    const detail = Object.keys(rest).length ? JSON.stringify(rest) : ''
    log(`${floID.slice(0, 8)}… ${event} ${detail}`)
  })

  engine.on('record', (r) => send({
    op: 'record',
    from: r.from,
    seq: r.seq,
    kind: r.kind,
    box: r.box,
    pubKey: r.pubKey || null,
    order: nextRecordOrder()
  }))

  engine.on('sent', (s) => send({
    op: 'sent',
    seq: s.seq,
    to: s.to,
    clientId: s.clientId,
    order: nextRecordOrder()
  }))

  engine.on('peer', (p) => send({
    op: 'peer',
    floID: p.floID,
    connected: p.connected,
    pubKey: p.pubKey || null
  }))

  await engine.start()
  stats.created++

  const slot = { engine, clients: new Set([session]) }
  registry.set(floID, slot)
  return slot
}

function ready() {
  if (!session.authorized) throw new Error('not authorized')
}

async function handle(msg) {
  if (!msg || typeof msg !== 'object') throw new Error('invalid message')

  if (msg.op === 'disconnect') {
    session.floID = null
    session.engine = null
    session.nonce = null
    session.authorized = false
    return
  }

  switch (msg.op) {
    case 'hello': {
      if (session.floID) throw new Error('already initialised')

      const { floID, pubKey } = msg
      if (!floID || !pubKey) throw new Error('floID and pubKey are required')

      const engine = await engineFor(floID, pubKey)
      session.floID = floID
      session.engine = engine
      session.nonce = b4a.toString(crypto.randomBytes(16), 'hex')
      session.authorized = false

      send({
        op: 'challenge',
        floID,
        coreKey: engine.coreKey,
        nonce: session.nonce,
        sessionStatement: sessionStatement(engine.coreKey, session.nonce),
        statement: engine.bindingStatement(),
        engineOnline: engine.online
      })
      return
    }

    case 'authorize': {
      if (!session.engine) throw new Error('send hello first')
      if (!session.nonce) throw new Error('no challenge in flight')

      if (!session.engine.verifySessionSignature(msg.sessionSig, session.nonce)) {
        throw new Error('session signature rejected')
      }

      if (!msg.sig) throw new Error('binding signature required')
      if (!session.engine.verifyBindingSignature(msg.sig)) {
        throw new Error('binding signature rejected')
      }

      if (!session.engine.online) await session.engine.bind(msg.sig)

      session.nonce = null
      session.authorized = true

      send({ op: 'ready', floID: session.floID, coreKey: session.engine.coreKey })
      return
    }

    case 'join': {
      ready()
      const peers = Array.isArray(msg.peers) ? msg.peers : []
      for (const peer of peers) {
        if (typeof peer === 'string' && peer) await session.engine.joinPeer(peer)
      }
      send({ op: 'joined', count: peers.length })
      return
    }

    case 'send': {
      ready()
      await session.engine.send(msg.to, msg.box, { clientId: msg.clientId })
      send({ op: 'sent', to: msg.to, clientId: msg.clientId || null })
      return
    }

    case 'ack':
    case 'read': {
      ready()
      await session.engine.appendRecord(msg.op, msg.box, { clientId: msg.clientId })
      send({ op: `${msg.op}-stored`, clientId: msg.clientId || null })
      return
    }

    case 'history': {
      ready()
      const entries = await session.engine.history(Number(msg.limit) || 200)
      send({ op: 'history', entries })
      return
    }

    case 'diag': {
      ready()
      const engine = session.engine
      const dht = engine.swarm && engine.swarm.dht
      send({
        op: 'diag',
        online: !!engine.online,
        coreKey: engine.coreKey,
        joined: Array.from(engine.joined || []),
        peers: Array.from((engine.peers && engine.peers.keys()) || []),
        dhtNodes: dht && dht.nodes ? dht.nodes.size : 0,
        bootstrapped: !!(dht && dht.bootstrapped),
        relayKeys: Array.from(engine.relayKeys || [])
      })
      return
    }

    case 'ping':
      send({ op: 'pong' })
      return

    default:
      throw new Error(`unknown op: ${msg.op}`)
  }
}

let queue = Promise.resolve()
function enqueue(msg) {
  queue = queue
    .then(() => handle(msg))
    .catch((err) => {
      log('op failed', msg && msg.op, err.message)
      send({ op: 'error', message: err.message, clientId: msg && msg.clientId })
    })
}

let input = ''
Bare.IPC.on('data', (chunk) => {
  input += b4a.toString(chunk)

  let index
  while ((index = input.indexOf('\n')) !== -1) {
    const line = input.slice(0, index)
    input = input.slice(index + 1)
    if (!line.trim()) continue

    let msg
    try {
      msg = JSON.parse(line)
    } catch {
      send({ op: 'error', message: 'invalid JSON' })
      continue
    }

    enqueue(msg)
  }
})

log('bridge started; storage root', path.join(DATA_ROOT, 'mesh-data'))
