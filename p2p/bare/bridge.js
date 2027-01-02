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
const fs = require('bare-fs')
const DHT = require('hyperdht')
const Hypercore = require('hypercore')
const hcrypto = require('hypercore-crypto')
const b4a = require('b4a')
const crypto = require('bare-crypto')

const { P2PEngine } = require('./engine')
const { sessionStatement, isPubKey } = require('./identity')
const { loadFloCrypto } = require('./flo-lib-bare')
const { WalletService, ADMIN_FLO_ID } = require('./wallet-service')
const codec = require('../ledger/codec')
const { audit, shortId, shortError } = require('./audit')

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
  authorized: false,
  // Group id -> symmetric key, registered by the page. Memory only (the host
  // mirrors it encrypted for restarts) and never exposed to clients.
  groupKeys: {},
  // WIF key registered by the page after authorization. Held in memory only,
  // so the service can tell whether a replicated record is addressed to this
  // identity and notify while the WebView is not running. Cleared on sign-out.
  privateKey: null
}

let walletService = null
let walletServiceGen = 0
let resettingWalletService = null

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

/**
 * Open a replicated record with this identity's key, if one is registered.
 * Returns the inner envelope only when it is addressed to this user, so the
 * host can post an accurate notification without a WebView. Group envelopes
 * are skipped: their symmetric key never leaves the UI.
 */
function incomingForUs(box) {
  if (!box || typeof box !== 'object') return null

  if (box.plain && typeof box.plain.g === 'string') {
    if (typeof floCrypto.aesDecrypt !== 'function') return null

    for (const gid of Object.keys(session.groupKeys || {})) {
      try {
        const json = floCrypto.aesDecrypt(box.plain.g, session.groupKeys[gid])
        const inner = JSON.parse(json)
        if (inner && inner.t === 'group' && inner.gid === gid) return inner
      } catch {
        // wrong key: try the next group
      }
    }
    return null
  }

  if (box.plain && typeof box.plain === 'object') {
    if (box.plain.to !== session.floID && typeof box.plain.payload === 'string' && box.plain.payload.startsWith('__WALLET_CTRL__:')) {
      console.log(`[wallet] control-not-for-us to=${String(box.plain.to).slice(0, 8)} session=${session.floID ? session.floID.slice(0, 8) : 'none'}`)
    }
    return box.plain.to === session.floID ? box.plain : null
  }

  if (!session.privateKey || typeof box.secret !== 'string') return null

  try {
    const inner = JSON.parse(floCrypto.decryptData(box, session.privateKey))
    return inner && inner.to === session.floID ? inner : null
  } catch {
    return null
  }
}

async function createEngine(floID, pubKey) {
  const engine = new P2PEngine({ floID, pubKey, dataDir: dataDirFor(floID) })
  let lastEnginePeerCount = null
  let lastDhtOnline = null
  let lastDhtFirewalled = null

  engine.on('log', ({ event, ...rest }) => {
    const detail = Object.keys(rest).length ? JSON.stringify(rest) : ''
    log(`${floID.slice(0, 8)}… ${event} ${detail}`)
    if (event === 'online') audit('engine-online', { floID: shortId(floID), ...rest })
    else if (event === 'peer-verified' && rest.floID) audit('peer-connected', { floID: shortId(rest.floID) })
    else if (event === 'peer-disconnected' && rest.floID) audit('peer-disconnected', { floID: shortId(rest.floID) })
    if (['net-status', 'dht-init', 'dht-network-change', 'dht-network-update'].includes(event)) {
      if (rest.enginePeers !== undefined && rest.enginePeers !== lastEnginePeerCount) {
        lastEnginePeerCount = rest.enginePeers
        audit('engine-peers', { count: rest.enginePeers, swarmConnections: rest.swarmConnections })
      }
      if (rest.dhtOnline !== lastDhtOnline || rest.dhtFirewalled !== lastDhtFirewalled) {
        lastDhtOnline = rest.dhtOnline
        lastDhtFirewalled = rest.dhtFirewalled
        audit('dht-status', { online: !!rest.dhtOnline, firewalled: !!rest.dhtFirewalled, nodes: rest.dhtNodes })
      }
    }
  })

  engine.on('record', (r) => {
    // Decrypt once here: this is the only layer that knows the account key and
    // it runs even when the activity (and its WebView) is destroyed.
    const inner = incomingForUs(r.box)
    const control = !!(inner && typeof inner.payload === 'string' &&
      inner.payload.startsWith('__WALLET_CTRL__:'))
    const mineKind = control
      ? 'WALLET_CTRL'
      : (inner && typeof inner.t === 'string' ? inner.t : null)
    if (control) {
      log('wallet control record', r.from)
      try {
        const payload = JSON.parse(inner.payload.slice('__WALLET_CTRL__:'.length))
        if (r.from !== session.floID) {
          handleWalletControl(r.from, payload).catch((err) => {
            log('wallet control failed', err.message)
            audit('control-failed', { from: shortId(r.from), op: String(payload && payload.op || ''), error: shortError(err) })
          })
        }
      } catch {}
    }

    send({
      op: 'record',
      from: r.from,
      seq: r.seq,
      kind: r.kind,
      box: r.box,
      pubKey: r.pubKey || null,
      order: nextRecordOrder(),
      mine: !!inner,
      mineKind
    })
  })

  engine.on('sent', (s) => send({
    op: 'sent',
    seq: s.seq,
    to: s.to,
    clientId: s.clientId,
    order: nextRecordOrder()
  }))

  engine.on('peer', (p) => {
    send({
      op: 'peer',
      floID: p.floID,
      connected: p.connected,
      pubKey: p.pubKey || null
    })
    if (p.connected) {
      retryWalletJoins(p.floID).catch(() => {})
      runWalletAutoJoin(p.floID).catch(() => {})
      requestWalletDirectorySeed(p.floID).catch(() => {})
    }
  })

  await engine.start()
  stats.created++

  const slot = { engine, clients: new Set([session]) }
  registry.set(floID, slot)
  return slot
}

function ready() {
  if (!session.authorized) throw new Error('not authorized')
}

async function resetWalletService () {
  stopWalletSync()
  walletJoinRetries.clear()
  walletJoinResponseAt.clear()
  walletPendingSends.clear()
  walletOutboxOwner = null
  walletDirectoryRequested.clear()
  walletServiceGen += 1
  const current = walletService
  walletService = null
  const closing = (async () => {
    if (current) {
      try { await current.close() } catch {}
    }
  })()
  resettingWalletService = closing
  try {
    await closing
  } finally {
    if (resettingWalletService === closing) resettingWalletService = null
  }
}

// `background: true` is for work the service does on its own (wallet-control records from the
// engine, join retries, finishing a pending join). page-closed clears session.authorized but keeps
// the engine and the registered key on purpose, so these must not require a live WebView.
async function walletForSession ({ background = false } = {}) {
  if (background) {
    if (!session.floID || !session.engine) throw new Error('no active identity')
  } else {
    ready()
  }
  if (!session.privateKey) throw new Error('wallet key not registered')
  if (resettingWalletService) {
    try { await resettingWalletService } catch {}
  }
  const gen = walletServiceGen
  if (walletService && walletService.identity && session.floID &&
      walletService.identity.floID !== session.floID) {
    throw new Error('wallet service identity mismatch')
  }
  ensureWalletOutboxLoaded()
  if (!walletService) {
    if (!session.floID) throw new Error('no active identity')
    const safeId = session.floID.replace(/[^A-Za-z0-9._-]/g, '_')
    walletService = new WalletService({
      root: path.join(DATA_ROOT, 'wallet-data', safeId),
      dht: null,
      identity: {
        floID: session.floID,
        pubKey: floCrypto.getPubKeyHex(session.privateKey),
        privKey: session.privateKey
      },
      sendControl: (to, payload) => sendWalletControl(to, payload),
      onlinePeerIds: () => session.engine && session.engine.peers ? [...session.engine.peers.keys()] : [],
      onProgress: (step) => {
        console.log('[wallet] progress ' + step)
        send({ op: 'wallet-progress', step })
      }
    })
  }
  const svc = walletService
  await svc.ready()
  if (svc !== walletService || gen !== walletServiceGen) {
    throw new Error('wallet service reset')
  }
  if (svc.identity && session.floID && svc.identity.floID !== session.floID) {
    throw new Error('wallet service account changed')
  }
  return svc
}

async function sendWalletControl (to, payload) {
  const inner = {
    t: 'WALLET',
    id: 'bg-' + Date.now() + '-' + Math.random().toString(36).slice(2, 8),
    ts: Date.now(),
    to,
    payload: '__WALLET_CTRL__:' + JSON.stringify(payload)
  }
  try {
    await session.engine.send(to, { plain: inner }, { clientId: inner.id })
    console.log(`[wallet] control-sent op=${payload.op} to=${String(to).slice(0, 8)} peerConnected=${!!(session.engine.peers && session.engine.peers.has(to))}`)
    audit('control-sent', { op: payload.op, to: shortId(to) })
  } catch (err) {
    console.log(`[wallet] control-send-failed op=${payload.op} to=${String(to).slice(0, 8)} ${err.message}`)
    audit('control-send-failed', { op: payload.op, to: shortId(to), error: shortError(err) })
    throw err
  }
}

async function handleWalletControl (from, payload) {
  if (!payload || typeof payload.op !== 'string') return
  console.log(`[wallet] control-recv op=${payload.op} from=${String(from).slice(0, 8)} authorized=${session.authorized}`)
  audit('control-received', { op: payload.op, from: shortId(from) })
  const wallets = await walletForSession({ background: true })
  if (payload.op === 'backup-check') {
    if (from !== ADMIN_FLO_ID) {
      audit('admin-backup-check-rejected', { peer: shortId(from), reason: 'not-admin' })
      return
    }
    const receipt = await wallets.handleBackupCheck(from, payload)
    if (receipt) {
      try {
        await sendWalletControl(from, receipt)
      } catch (err) {
        audit('admin-backup-check-received', { failed: true, error: shortError(err) })
      }
    }
    return
  }
  if (payload.op === 'backup-receipt') {
    const accepted = wallets.handleBackupReceipt(from, payload)
    if (accepted) send({ op: 'wallet-event', kind: 'backup' })
    return
  }
  if (Array.isArray(payload.directory)) {
    try { await wallets.seedDirectoryEntries(payload.directory) } catch {}
  }
  if (payload.op === 'directory-seed') {
    console.log(`[wallet] directory-seed from=${String(from).slice(0, 8)} entries=${payload.directory ? payload.directory.length : 0}`)
    send({ op: 'wallet-event', kind: 'directory' })
    return
  }
  if (payload.op === 'directory-request') {
    try {
      const directory = await wallets.exportDirectoryEntries()
      if (directory.length) await sendWalletControl(from, { op: 'directory-seed', directory })
    } catch {}
    return
  }
  let reply = null
  if (payload.op === 'add-request') reply = await wallets.bareAddRequest(from, payload)
  else if (payload.op === 'join-response') {
    // A join request is signed by the joiner; only accept it from the joiner itself.
    let joiner = null
    try { joiner = wallets.joinRequestAccount(payload.request) } catch {}
    if (joiner !== from) {
      console.log(`[wallet] control-rejected join-response from=${String(from).slice(0, 8)} joiner=${joiner ? joiner.slice(0, 8) : '?'}`)
      return
    }
    reply = await wallets.bareJoinResponse(from, payload)
  } else if (payload.op === 'approved') {
    const done = await wallets.bareApproved(from, payload)
    console.log(`[wallet] control-approved done=${done}`)
  }
  if (reply) {
    if (reply.op === 'approved') {
      try {
        const directory = await wallets.exportDirectoryEntries()
        if (directory.length) reply.directory = directory
      } catch {}
    }
    await sendWalletControl(from, reply)
  }
  console.log(`[wallet] control-done op=${payload.op} reply=${reply ? reply.op : 'none'}`)
  send({ op: 'wallet-event', kind: payload.op })
}

function queueWalletJoinRetry (wallet, to) {
  if (!wallet || !wallet.key || !to) return
  const key = wallet.key + ':' + to
  const existing = walletJoinRetries.get(key)
  walletJoinRetries.set(key, {
    walletId: wallet.id,
    walletKey: wallet.key,
    assetId: wallet.assetId || '',
    decimals: Number.isInteger(wallet.decimals) ? wallet.decimals : 0,
    name: wallet.name || 'Wallet',
    to,
    attempts: existing ? existing.attempts || 0 : 0,
    createdAt: existing ? existing.createdAt : Date.now(),
    lastAttempt: existing ? existing.lastAttempt || 0 : 0,
    nextAt: Date.now() + 20000
  })
}

// A first send to a new address is also an Add Holder operation. Start the
// add-request handshake immediately, but do not block the UI on it: queue the
// transfer and append it once the recipient becomes a member. The queue is
// persisted so pending/failed states survive a bridge restart.
const PENDING_SEND_TTL_MS = 30 * 60 * 1000
const FAILED_SEND_TTL_MS = 7 * 24 * 60 * 60 * 1000

function walletOutboxDir (floID = session.floID) {
  const safeId = String(floID || '').replace(/[^A-Za-z0-9._-]/g, '_')
  return path.join(DATA_ROOT, 'wallet-data', safeId)
}

function saveWalletOutbox () {
  if (!session.floID || walletOutboxOwner !== session.floID) return
  try {
    const dir = walletOutboxDir(session.floID)
    fs.mkdirSync(dir, { recursive: true })
    fs.writeFileSync(path.join(dir, 'outbox.json'), JSON.stringify([...walletPendingSends.values()], null, 2))
  } catch (err) {
    log('outbox save failed', err && err.message ? err.message : err)
  }
}

function ensureWalletOutboxLoaded () {
  if (!session.floID || walletOutboxOwner === session.floID) return
  walletPendingSends.clear()
  walletOutboxOwner = session.floID
  let entries = []
  try {
    entries = JSON.parse(fs.readFileSync(path.join(walletOutboxDir(session.floID), 'outbox.json'), 'utf8'))
  } catch {}
  const now = Date.now()
  for (const raw of Array.isArray(entries) ? entries : []) {
    if (!raw || typeof raw.key !== 'string' || !raw.walletId || !raw.to || raw.amount === undefined) continue
    const entry = {
      ...raw,
      amount: String(raw.amount),
      status: raw.status === 'failed' ? 'failed' : 'pending',
      attempts: Number(raw.attempts) || 0,
      createdAt: Number(raw.createdAt) || now
    }
    if (entry.status === 'pending' && now - entry.createdAt > PENDING_SEND_TTL_MS) {
      entry.status = 'failed'
      entry.failedAt = entry.failedAt || now
      entry.error = entry.error || 'Timed out waiting for the recipient'
    }
    if (entry.status === 'failed' && now - (entry.failedAt || entry.createdAt) > FAILED_SEND_TTL_MS) continue
    walletPendingSends.set(entry.key, entry)
    if (entry.status === 'pending' && entry.walletKey) {
      queueWalletJoinRetry({
        id: entry.walletId,
        key: entry.walletKey,
        assetId: entry.assetId || '',
        name: entry.name || 'Wallet'
      }, entry.to)
    }
  }
  saveWalletOutbox()
}

function markOutboxFailed (key, entry, reason) {
  if (!entry || entry.status === 'failed') return
  entry.status = 'failed'
  entry.failedAt = Date.now()
  entry.error = reason || 'Transfer failed'
  saveWalletOutbox()
  send({ op: 'wallet-event', kind: 'failed' })
  console.log(`[wallet] send failed ${String(entry.walletId || '').slice(0, 8)} -> ${String(entry.to || '').slice(0, 8)} ${entry.error}`)
}

function outboxHistoryFor (walletId) {
  const out = []
  for (const entry of walletPendingSends.values()) {
    if (!entry || entry.walletId !== walletId) continue
    if (entry.status !== 'pending' && entry.status !== 'failed') continue
    out.push({
      type: 'TRANSFER',
      amount: String(entry.amount),
      from: entry.from || session.floID,
      to: entry.to,
      status: entry.status,
      txId: 'outbox-' + entry.key,
      ts: entry.status === 'failed' ? (entry.failedAt || entry.createdAt) : entry.createdAt,
      error: entry.error || ''
    })
  }
  return out
}

function withOutboxHistory (st) {
  if (!st) return st
  ensureWalletOutboxLoaded()
  const extra = outboxHistoryFor(st.id)
  if (!extra.length) return st
  return { ...st, history: [...extra, ...(st.history || [])] }
}

async function startHolderAddRequest (wallets, meta, to) {
  if (!meta || !to || to === session.floID) return
  queueWalletJoinRetry(meta, to)
  let directory = []
  try { directory = await wallets.exportDirectoryEntries() } catch {}
  try {
    const payload = {
      op: 'add-request',
      walletKey: meta.key,
      assetId: meta.assetId,
      decimals: Number.isInteger(meta.decimals) ? meta.decimals : 0,
      name: meta.name,
      role: 'holder',
      to,
      directory
    }
    let proof = null
    try { proof = await wallets.signAddRequest(payload) } catch {}
    await sendWalletControl(to, { ...payload, proof })
  } catch (err) {
    console.log(`[wallet] add-holder request failed ${String(to).slice(0, 8)} ${err && err.message ? err.message : err}`)
  }
}

async function processPendingWalletSends () {
  if (walletPendingSendBusy || !walletPendingSends.size) return
  walletPendingSendBusy = true
  try {
    ensureWalletOutboxLoaded()
    const now = Date.now()
    for (const [key, entry] of [...walletPendingSends]) {
      if (entry.status !== 'pending') {
        if (now - (entry.failedAt || entry.createdAt) > FAILED_SEND_TTL_MS) walletPendingSends.delete(key)
        continue
      }
      if (now - entry.createdAt > PENDING_SEND_TTL_MS) {
        markOutboxFailed(key, entry, 'Timed out waiting for the recipient')
        continue
      }
    }

    let wallets
    try { wallets = await walletForSession({ background: true }) } catch { return }
    if (wallets.adminHandoffRunning || wallets._bgBackupClosing) return
    for (const [key, entry] of [...walletPendingSends]) {
      if (entry.status !== 'pending') continue
      let members = []
      try { members = await wallets.members(entry.walletId) } catch { continue }
      if (!(members || []).some((m) => m.account === entry.to)) continue
      try {
        await wallets.send(entry.walletId, entry.to, entry.amount)
        walletPendingSends.delete(key)
        saveWalletOutbox()
        send({ op: 'wallet-event', kind: 'sync' })
        console.log(`[wallet] pending send delivered ${String(entry.walletId).slice(0, 8)} -> ${String(entry.to).slice(0, 8)}`)
      } catch (err) {
        entry.attempts += 1
        const reason = err && err.message ? err.message : String(err)
        if (entry.attempts >= 5) markOutboxFailed(key, entry, reason)
        else {
          saveWalletOutbox()
          console.log(`[wallet] pending send attempt failed ${String(entry.walletId).slice(0, 8)} ${reason}`)
        }
      }
    }
  } finally {
    walletPendingSendBusy = false
  }
}

async function retryWalletJoins (peerID = null) {
  if (walletJoinRetryBusy || !walletJoinRetries.size) return
  walletJoinRetryBusy = true
  try {
    const now = Date.now()
    for (const [key, entry] of [...walletJoinRetries.entries()]) {
      if (peerID && entry.to !== peerID) continue
      if (now - entry.createdAt > 30 * 60 * 1000 || entry.attempts >= 12) {
        walletJoinRetries.delete(key)
        continue
      }
      if (!peerID && now < entry.nextAt) continue
      // Records persist in our log and the recipient de-duplicates them, so a resend only helps when
      // the first one was lost. Never append faster than every 30s on reconnect.
      if (entry.lastAttempt && now - entry.lastAttempt < (peerID ? 30000 : 2000)) continue
      let wallets
      try { wallets = await walletForSession({ background: true }) } catch { continue }
      if (wallets.adminHandoffRunning || wallets._bgBackupClosing) continue
      let members
      try { members = await wallets.members(entry.walletId) } catch { continue }
      if ((members || []).some((m) => m.account === entry.to)) {
        walletJoinRetries.delete(key)
        continue
      }
      if (!session.engine || !session.engine.peers || !session.engine.peers.has(entry.to)) {
        entry.nextAt = now + 3000
        continue
      }
      entry.attempts += 1
      entry.lastAttempt = now
      // exponential backoff: 20s, 40s, 80s ... capped at 5 min
      entry.nextAt = now + Math.min(20000 * 2 ** (entry.attempts - 1), 5 * 60 * 1000)
      try {
        const payload = {
          op: 'add-request',
          walletKey: entry.walletKey,
          assetId: entry.assetId,
          decimals: Number.isInteger(entry.decimals) ? entry.decimals : 0,
          name: entry.name,
          role: 'holder',
          to: entry.to
        }
        let proof = null
        try { proof = await wallets.signAddRequest(payload) } catch {}
        await sendWalletControl(entry.to, { ...payload, proof })
      } catch {}
    }
  } finally {
    walletJoinRetryBusy = false
  }
}

function prewarmWallet () {
  walletForSession({ background: true })
    .then((wallets) => wallets.prewarmAll())
    .catch(() => {})
}

let walletSyncTimer = null
let walletPendingTimer = null
let walletAutoJoinTimer = null
let walletAutoJoining = false
let walletSyncBusy = false
const walletJoinRetries = new Map()
const walletPendingSends = new Map()
const walletDirectoryRequested = new Set()
let walletPendingSendBusy = false
let walletOutboxOwner = null
let walletJoinRetryTimer = null
let walletJoinRetryBusy = false
let walletSyncRuns = 0
let walletSyncErrors = 0

function stopWalletSync () {
  for (const timer of [walletPendingTimer, walletAutoJoinTimer, walletJoinRetryTimer, walletSyncTimer]) {
    if (timer) clearInterval(timer)
  }
  walletPendingTimer = null
  walletAutoJoinTimer = null
  walletJoinRetryTimer = null
  walletSyncTimer = null
  walletSyncBusy = false
}

async function requestWalletDirectorySeed (peerID) {
  if (!peerID || walletDirectoryRequested.has(peerID)) return
  if (!session.privateKey || !session.engine) return
  walletDirectoryRequested.add(peerID)
  try {
    const wallets = await walletForSession({ background: true })
    if (wallets.directoryCore && wallets.directoryCore.length > 0) return
    await sendWalletControl(peerID, { op: 'directory-request' })
  } catch {
    walletDirectoryRequested.delete(peerID)
  }
}

function startWalletSync () {
  ensureWalletOutboxLoaded()
  if (!walletPendingTimer) {
    walletPendingTimer = setInterval(() => {
      if (!session.privateKey || !session.engine) return
      walletForSession({ background: true })
        .then((wallets) => wallets.syncPending())
        .then((changed) => { if (changed) send({ op: 'wallet-event', kind: 'pending' }) })
        .catch(() => {})
      processPendingWalletSends().catch(() => {})
    }, 1000)
  }
  if (!walletAutoJoinTimer) {
    walletAutoJoinTimer = setInterval(() => {
      runWalletAutoJoin().catch(() => {})
    }, 12000)
  }
  if (!walletJoinRetryTimer) {
    walletJoinRetryTimer = setInterval(() => {
      retryWalletJoins().catch(() => {})
    }, 5000)
  }
  if (walletSyncTimer) return
  walletSyncTimer = setInterval(() => {
    if (!session.privateKey || !session.engine) return
    if (walletSyncBusy) return
    walletSyncBusy = true
    walletSyncRuns += 1
    console.log('[wallet] sync-tick ' + walletSyncRuns)
    walletForSession({ background: true })
      .then(async (wallets) => {
        try {
          const dht = wallets.dht
          let nodes = null
          try { nodes = dht && dht.nodes ? dht.nodes.length : null } catch {}
          console.log(`[wallet] dht-status online=${!!(dht && dht.online)} firewalled=${!!(dht && dht.firewalled)} nodes=${nodes}`)
        } catch {}
        let changed = await wallets.syncAll()
        wallets.syncDirectoryReplicas().catch(() => {})
        if (session.floID === ADMIN_FLO_ID) {
          try {
            const profile = await wallets.syncAdminProfile()
            if (profile.changed) {
              changed = true
              try { await wallets.publishDirectory() } catch {}
            }
          } catch {}
        }
        if (changed) {
          if (session.floID === ADMIN_FLO_ID) {
            try { await wallets.publishBalanceIndex() } catch {}
          }
          if (!wallets.adminHandoffRunning && !wallets._bgBackupClosing) {
            try { await wallets.promoteIndexers() } catch {}
          }
        }
        if (wallets.directoryCore && wallets.directoryCore.length === 0 && session.engine && session.engine.peers) {
          for (const peerID of session.engine.peers.keys()) {
            requestWalletDirectorySeed(peerID).catch(() => {})
          }
        }
        return changed
      })
      .then((changed) => {
        if (changed) {
          audit('sync-complete', { floID: shortId(session.floID) })
          send({ op: 'wallet-event', kind: 'sync' })
        }
      })
      .catch((err) => { audit('sync-failed', { error: shortError(err) }) })
      .finally(() => { walletSyncBusy = false })
  }, 10000)
}

// Recipient side of the join handshake. Called by a timer and, with `onlyPeer`, the moment a link to
// a wallet member comes up, so the join-response does not wait for the next tick. A response is not
// repeated to the same target within JOIN_RESPONSE_GAP; every resend appends to our message log.
const walletJoinResponseAt = new Map()
const JOIN_RESPONSE_GAP = 30000
const JOIN_RESPONSE_PEER_GAP = 5000

async function runWalletAutoJoin (onlyPeer = null) {
  if (!session.privateKey || !session.engine || session.floID === ADMIN_FLO_ID || walletAutoJoining) return
  walletAutoJoining = true
  try {
    const wallets = await walletForSession({ background: true })
    const result = await wallets.autoJoinRequests()
    if (result.changed) send({ op: 'wallet-event', kind: 'discover' })
    for (const request of result.requests) {
      const targets = Array.isArray(request.targets) && request.targets.length
        ? request.targets
        : [ADMIN_FLO_ID]
      for (const target of [...new Set(targets)]) {
        if (!target || target === session.floID) continue
        if (onlyPeer && target !== onlyPeer) continue
        const key = request.walletKey + ':' + target
        const gap = onlyPeer ? JOIN_RESPONSE_PEER_GAP : JOIN_RESPONSE_GAP
        const now = Date.now()
        if (now - (walletJoinResponseAt.get(key) || 0) < gap) continue
        walletJoinResponseAt.set(key, now)
        try {
          await sendWalletControl(target, { op: 'join-response', request: request.request })
        } catch {}
      }
    }
  } finally {
    walletAutoJoining = false
  }
}

function walletRequest (msg, op, payload, error) {
  if (msg && msg.__walletTimedOut) return
  if (error) audit('wallet-rpc-failed', { op: msg && msg.op ? msg.op : 'wallet', error: shortError(error) })
  send({
    op: error ? 'wallet-error' : op,
    requestId: msg.requestId || null,
    ...(error ? { error } : payload)
  })
}

/**
 * Only one identity may replicate at a time. The engine is kept alive when the
 * WebView goes away (activity closed) so the foreground service still receives
 * and notifies, but it must stop when the account changes or the user signs
 * out: a stale engine keeps joining the same contacts' topics and handing the
 * same records to the bridge, which duplicated messages for the new account.
 */
async function stopOtherEngines(keepFloID) {
  for (const [floID, slot] of registry) {
    if (floID === keepFloID) continue

    registry.delete(floID)
    stats.closed++
    log(`closing engine for previous identity ${floID.slice(0, 8)}…`)

    const shutdown = Promise.resolve()
      .then(() => slot.engine.close())
      .catch((err) => log('engine close failed', err.message))

    closing.set(floID, shutdown)
    shutdown.finally(() => closing.delete(floID))
    await shutdown
  }
}

async function handle(msg) {
  if (!msg || typeof msg !== 'object') throw new Error('invalid message')

  if (msg.op === 'page-closed') {
    // The activity (and its WebView) is gone. Keep the engine and the
    // registered key so background notifications keep working, but require a
    // fresh signature before any client can write through this session again.
    session.authorized = false
    session.nonce = null
    return
  }

  if (msg.op === 'disconnect' || msg.op === 'logout') {
    if (msg.op === 'logout') audit('logout-start', { floID: shortId(session.floID) })
    if (session.floID === ADMIN_FLO_ID) {
      try {
        const wallets = await walletForSession({ background: true })
        const handoff = await Promise.race([
          wallets.handoffAdminWallets(),
          new Promise((resolve) => setTimeout(() => resolve(null), 180000))
        ])
        if (handoff && handoff.ok) {
          audit('logout-handoff-ok', { floID: shortId(session.floID) })
        } else {
          audit('logout-blocked', { floID: shortId(session.floID), reason: 'handoff-required' })
          send({ op: 'logout-blocked', reason: 'handoff-required' })
          return
        }
      } catch (err) {
        log('admin wallet backup failed', err && err.message ? err.message : String(err))
        audit('logout-blocked', { floID: shortId(session.floID), error: shortError(err) })
        send({ op: 'logout-blocked', reason: shortError(err) })
        return
      }
    }
    session.adminHandoffDone = 0
    session.floID = null
    session.engine = null
    session.nonce = null
    session.authorized = false
    session.privateKey = null
    session.groupKeys = {}
    await resetWalletService()
    // Sign-out is also a stop: a signed-out account must not keep replicating
    // (and holding a registered key) in the background.
    if (msg.op === 'logout') await stopOtherEngines(null)
    if (msg.op === 'logout') {
      audit('logout-complete')
      send({ op: 'logout-done' })
    }
    return
  }

  switch (msg.op) {
    case 'hello': {
      const { floID, pubKey } = msg
      if (!floID || !pubKey) throw new Error('floID and pubKey are required')

      // The WebView may reconnect (page reload, activity restart, or the host
      // page closing while the service keeps running). Same identity: reuse
      // the engine and the registered key instead of tearing the session down.
      // Different identity: it is an account switch, so the previous session
      // must stop and its key must be forgotten.
      if (session.floID === floID && session.engine) {
        session.nonce = b4a.toString(crypto.randomBytes(16), 'hex')
        session.authorized = false
        send({
          op: 'challenge',
          floID,
          coreKey: session.engine.coreKey,
          nonce: session.nonce,
          sessionStatement: sessionStatement(session.engine.coreKey, session.nonce),
          statement: session.engine.bindingStatement(),
          engineOnline: session.engine.online
        })
        return
      }

      if (walletService && walletService.identity && walletService.identity.floID !== floID) {
        await resetWalletService()
      }
      if (session.floID) {
        await resetWalletService()
        session.adminHandoffDone = 0
        session.floID = null
        session.engine = null
        session.nonce = null
        session.authorized = false
        session.privateKey = null
        session.groupKeys = {}
      }

      const engine = await engineFor(floID, pubKey)
      await stopOtherEngines(floID)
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
      prewarmWallet()
      startWalletSync()

      audit('bridge-authorize-ok', { floID: shortId(session.floID), admin: session.floID === ADMIN_FLO_ID })
      send({
        op: 'ready',
        floID: session.floID,
        admin: session.floID === ADMIN_FLO_ID,
        coreKey: session.engine.coreKey
      })
      return
    }

    case 'registerGroups': {
      ready()
      const groups = msg.groups && typeof msg.groups === 'object' ? msg.groups : {}
      session.groupKeys = {}

      for (const [gid, key] of Object.entries(groups)) {
        if (typeof gid !== 'string' || !gid || typeof key !== 'string' || !key) continue
        session.groupKeys[gid] = key
        try {
          await session.engine.joinPeer(gid)
        } catch {
          // group topic join is best effort
        }
      }

      send({ op: 'groups-registered', count: Object.keys(session.groupKeys).length })
      return
    }

    case 'restoreSession': {
      const { floID, privateKey } = msg
      if (typeof floID !== 'string' || !floID) throw new Error('floID required')
      if (typeof privateKey !== 'string' || !privateKey) throw new Error('privateKey required')
      if (floCrypto.getFloID(privateKey) !== floID) throw new Error('private key does not match this identity')

      const pubKey = floCrypto.getPubKeyHex(privateKey)
      await resetWalletService()
      const engine = await engineFor(floID, pubKey)
      await stopOtherEngines(floID)

      if (!engine.online) {
        const sig = floCrypto.signData(engine.bindingStatement(), privateKey)
        await engine.bind(sig)
      }

      session.adminHandoffDone = 0
      session.floID = floID
      session.engine = engine
      session.nonce = null
      session.authorized = true
      session.privateKey = privateKey
      prewarmWallet()
      startWalletSync()
      session.groupKeys = {}

      const groups = msg.groups && typeof msg.groups === 'object' ? msg.groups : {}
      for (const [gid, key] of Object.entries(groups)) {
        if (typeof gid !== 'string' || !gid || typeof key !== 'string' || !key) continue
        session.groupKeys[gid] = key
        try {
          await engine.joinPeer(gid)
        } catch {
          // group topic join is best effort
        }
      }

      send({ op: 'session-restored', floID, admin: floID === ADMIN_FLO_ID })
      audit('session-restore-ok', { floID: shortId(floID), admin: floID === ADMIN_FLO_ID })
      return
    }

    case 'registerKey': {
      ready()
      if (typeof msg.privateKey !== 'string' || !msg.privateKey) {
        throw new Error('privateKey required')
      }
      if (floCrypto.getFloID(msg.privateKey) !== session.floID) {
        throw new Error('private key does not match this identity')
      }
      session.privateKey = msg.privateKey
      prewarmWallet()
      send({ op: 'key-registered' })
      return
    }

    case 'wallet-list': {
      try {
        const wallets = await walletForSession()
        const state = await wallets.roleState()
        walletRequest(msg, 'wallet-list', {
          wallets: state.wallets,
          role: state.role,
          adminId: state.adminId,
          needsInvite: state.needsInvite
        })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-add-writer': {
      try {
        const wallets = await walletForSession()
        walletRequest(msg, 'wallet-add-writer', await wallets.addWriterToBase(msg.walletId, msg.writerKey, msg.account, msg.pubKey))
        send({ op: 'wallet-event', kind: 'sync' })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-note-add-role': {
      try {
        const wallets = await walletForSession()
        walletRequest(msg, 'wallet-note-add-role', await wallets.noteAddRole(msg.walletId, msg.account, msg.role))
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-set-role': {
      try {
        const wallets = await walletForSession()
        const result = await wallets.setRole(msg.walletId, msg.account, msg.role)
        walletRequest(msg, 'wallet-set-role', { result })
        send({ op: 'wallet-event', kind: 'sync' })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-writer-key': {
      try {
        const wallets = await walletForSession()
        walletRequest(msg, 'wallet-writer-key', { writerKey: await wallets.writerCoreKey(msg.publicKey) })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-join-for': {
      try {
        const wallets = await walletForSession()
        walletRequest(msg, 'wallet-join-for', await wallets.joinForWallet(msg.key, msg.asset))
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-state-key': {
      try {
        const wallets = await walletForSession()
        const result = await wallets.stateByKey(msg.key, msg.asset, msg.name, msg.writerKey, msg.writerSecret)
        send({ op: 'wallet-progress', step: 'bridge:state-got' })
        walletRequest(msg, 'wallet-state-key', withOutboxHistory(result))
        send({ op: 'wallet-progress', step: 'bridge:state-sent' })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-state': {
      try {
        const wallets = await walletForSession()
        walletRequest(msg, 'wallet-state', { wallet: withOutboxHistory(await wallets.state(msg.walletId)) })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-session': {
      try {
        const wallets = await walletForSession()
        walletRequest(msg, 'wallet-session', {
          floID: session.floID,
          authorized: session.authorized,
          root: wallets.root,
          metaFile: wallets.metaFile,
          metas: wallets.metas.map((m) => ({ name: m.name, account: m.account })),
          syncTimer: !!walletSyncTimer,
          pendingTimer: !!walletPendingTimer,
          syncRuns: walletSyncRuns,
          syncErrors: walletSyncErrors
        })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-repair': {
      try {
        const wallets = await walletForSession()
        walletRequest(msg, 'wallet-repair', { result: await wallets.repairWallet(msg.walletId) })
        send({ op: 'wallet-event', kind: 'sync' })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-delete': {
      try {
        if (msg.confirm !== 'DELETE_WALLET') throw new Error('confirmation required')
        const wallets = await walletForSession()
        walletRequest(msg, 'wallet-delete', { result: await wallets.deleteWallet(msg.walletId) })
        send({ op: 'wallet-event', kind: 'sync' })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-reset': {
      try {
        const wallets = await walletForSession()
        walletRequest(msg, 'wallet-reset', { result: await wallets.resetWalletStorage(msg.walletId) })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-reconnect': {
      try {
        const wallets = await walletForSession()
        walletRequest(msg, 'wallet-reconnect', { debug: await wallets.reconnect(msg.walletId) })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-debug': {
      try {
        const wallets = await walletForSession()
        walletRequest(msg, 'wallet-debug', { debug: await wallets.debug(msg.walletId) })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-members': {
      try {
        const wallets = await walletForSession()
        walletRequest(msg, 'wallet-members', { members: await wallets.members(msg.walletId) })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-directory': {
      try {
        const wallets = await walletForSession()
        walletRequest(msg, 'wallet-directory', { debug: await wallets.directoryDebug() })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-public-debug': {
      try {
        const wallets = await walletForSession()
        walletRequest(msg, 'wallet-public-debug', { debug: await wallets.publicDebug(msg.key) })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-promote-indexers': {
      try {
        const wallets = await walletForSession()
        walletRequest(msg, 'wallet-promote-indexers', { changed: await wallets.promoteIndexers() })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-search': {
      try {
        const wallets = await walletForSession()
        walletRequest(msg, 'wallet-search', {
          floID: msg.floID,
          tokens: await wallets.searchAccount(msg.floID)
        })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-create': {
      try {
        const wallets = await walletForSession()
        const meta = await wallets.createWallet({
          name: msg.name, assetId: msg.assetId, cap: msg.cap, decimals: msg.decimals
        })
        walletRequest(msg, 'wallet-create', { wallet: await wallets.state(meta.id) })
        send({ op: 'wallet-event', kind: 'sync' })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-issue': {
      try {
        const wallets = await walletForSession()
        walletRequest(msg, 'wallet-issue', { wallet: await wallets.issue(msg.walletId, msg.amount) })
        send({ op: 'wallet-event', kind: 'sync' })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-invite': {
      try {
        const wallets = await walletForSession()
        const inv = wallets.invite(msg.walletId)
        walletRequest(msg, 'wallet-invite', { inviteCode: inv.code, expiresAt: inv.expiresAt })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-publish-invite': {
      try {
        if (session.floID !== ADMIN_FLO_ID) throw new Error('only the admin can publish an invite')
        const expiresAt = Date.now() + 10 * 60 * 1000
        const signed = codec.signOperation({
          v: 1,
          type: 'WALLET_INVITE',
          exp: expiresAt,
          k: msg.invite.k,
          a: msg.invite.a,
          admin: session.floID,
          pubKey: floCrypto.getPubKeyHex(session.privateKey),
          signer: session.floID
        }, session.privateKey)
        await putCode('ranchimall-invite-code-v1:', msg.code, signed)
        walletRequest(msg, 'wallet-publish-invite', { expiresAt })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-fetch-invite': {
      try {
        const payload = await getCode('ranchimall-invite-code-v1:', msg.code)
        if (!payload.exp || payload.exp < Date.now()) throw new Error('that invite code has expired')
        if (payload.admin !== ADMIN_FLO_ID) throw new Error('invite was not issued by the admin')
        if (!codec.verifyOperation(payload, payload.pubKey)) throw new Error('invalid invite signature')
        if (codec.floIDFor(payload.pubKey) !== payload.admin) throw new Error('invalid admin key')
        walletRequest(msg, 'wallet-fetch-invite', { k: payload.k, a: payload.a, exp: payload.exp })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-publish-code': {
      try {
        const expiresAt = Date.now() + 10 * 60 * 1000
        await putCode('ranchimall-join-code-v1:', msg.code, { v: 1, exp: expiresAt, request: msg.request })
        walletRequest(msg, 'wallet-publish-code', { expiresAt })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-fetch-code': {
      try {
        const payload = await getCode('ranchimall-join-code-v1:', msg.code)
        if (!payload.exp || payload.exp < Date.now()) throw new Error('that join code has expired')
        walletRequest(msg, 'wallet-fetch-code', { request: payload.request })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-new-writer': {
      try {
        const kp = hcrypto.keyPair()
        const writerKey = Hypercore.key({
          version: 1,
          signers: [{ publicKey: kp.publicKey }]
        }).toString('hex')
        walletRequest(msg, 'wallet-new-writer', {
          writerKey,
          writerSecret: b4a.toString(kp.secretKey, 'hex'),
          writerPublicKey: b4a.toString(kp.publicKey, 'hex')
        })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-sign-add-request': {
      try {
        const wallets = await walletForSession()
        walletRequest(msg, 'wallet-sign-add-request', { proof: await wallets.signAddRequest(msg) })
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-admin-handoff': {
      try {
        const wallets = await walletForSession()
        if (!wallets.isAdmin) {
          walletRequest(msg, 'wallet-admin-handoff', { handoff: { ok: true, admin: false } })
          return
        }
        const handoff = await wallets.handoffAdminWallets()
        if (handoff.ok) session.adminHandoffDone = Date.now()
        audit(handoff.ok ? 'admin-handoff-verified' : 'admin-handoff-blocked', {
          published: handoff.published || 0,
          missing: handoff.missing || 0,
          pending: handoff.pending || 0,
          failed: handoff.failed || 0
        })
        walletRequest(msg, 'wallet-admin-handoff', { handoff })
      } catch (err) {
        audit('admin-handoff-blocked', { error: shortError(err) })
        walletRequest(msg, null, null, err.message)
      }
      return
    }

    case 'wallet-register-holder': {
      try {
        const wallets = await walletForSession()
        const result = await wallets.registerHolder({
          key: msg.key,
          asset: msg.asset,
          writerKey: msg.writerKey,
          writerSecret: msg.writerSecret
        })
        walletRequest(msg, 'wallet-register-holder', result)
      } catch (err) { walletRequest(msg, null, null, err.message) }
      return
    }

    case 'wallet-join': {
      try {
        const wallets = await walletForSession()
        const joined = await wallets.join(msg.code)
        walletRequest(msg, 'wallet-join', { wallet: joined.wallet, requestCode: joined.requestCode })
      } catch (err) {
        const step = walletService ? walletService.joinStep : 'no-service'
        walletRequest(msg, null, null, err.message + ' [' + step + ']')
      }
      return
    }

    case 'wallet-approve': {
      try {
        const wallets = await walletForSession()
        walletRequest(msg, 'wallet-approve', { wallet: await wallets.approve(msg.code) })
        send({ op: 'wallet-event', kind: 'sync' })
      } catch (err) {
        const step = walletService ? walletService.approveStep : 'no-service'
        walletRequest(msg, null, null, err.message + ' [' + step + ']')
      }
      return
    }

    case 'wallet-send': {
      try {
        const wallets = await walletForSession()
        const meta = wallets.getMeta(msg.walletId)
        // Sending is also the trigger to connect: join the recipient's peer
        // topic without waiting for a manual connect step.
        if (msg.to && msg.to !== session.floID && session.engine && typeof session.engine.joinPeer === 'function') {
          try { await session.engine.joinPeer(msg.to) } catch {}
        }
        let members = []
        try { members = await wallets.members(msg.walletId) } catch {}
        const alreadyMember = (members || []).some((m) => m.account === msg.to)
        // The ledger permits a transfer to any valid FLO ID, even before that
        // address is a registered holder. Book the transfer immediately so it
        // never depends on an add-holder handshake and never expires. The
        // recipient's public-directory auto-join path is the durable,
        // recipient-initiated way to become a writer later.
        const sent = await wallets.send(msg.walletId, msg.to, msg.amount)
        if (!alreadyMember && msg.to !== session.floID) {
          // Opportunistic fast path only; the recipient can still discover the
          // balance through the public directory and initiate the join alone.
          startHolderAddRequest(wallets, meta, msg.to).catch(() => {})
        }
        walletRequest(msg, 'wallet-send', { wallet: sent })
        send({ op: 'wallet-event', kind: 'sync' })
      } catch (err) { walletRequest(msg, null, null, err.message) }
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
const walletQueues = new Map()
let walletHandoffGate = null

// Wallet reads and invite generation must not sit behind a slow wallet open.
// Wallet mutations are serialized per wallet separately from the messaging queue.
const WALLET_MUTATIONS = new Set([
  'wallet-create', 'wallet-issue', 'wallet-send', 'wallet-approve', 'wallet-join',
  'wallet-join-for', 'wallet-state-key', 'wallet-add-writer', 'wallet-note-add-role',
  'wallet-set-role', 'wallet-repair', 'wallet-delete', 'wallet-reset',
  'wallet-reconnect', 'wallet-promote-indexers', 'wallet-admin-handoff',
  'wallet-register-holder'
])

function walletMutationKey(msg, op) {
  if (msg && typeof msg.walletId === 'string' && msg.walletId) return msg.walletId
  if (msg && typeof msg.key === 'string' && msg.key) return msg.key
  if (msg && typeof msg.code === 'string' && msg.code) return msg.code
  if (msg && typeof msg.account === 'string' && msg.account) return msg.account
  return op
}

function enqueueWalletMutation(msg, op, fail) {
  const key = walletMutationKey(msg, op)
  let state = walletQueues.get(key)
  if (!state) {
    state = { tail: Promise.resolve(), pending: 0 }
    walletQueues.set(key, state)
  }
  const waitForHandoff = op !== 'wallet-admin-handoff' && walletHandoffGate
  let releaseHandoff = null
  let handoffGate = null
  let handoffWait = null
  if (op === 'wallet-admin-handoff') {
    const waits = []
    for (const [otherKey, other] of walletQueues) {
      if (otherKey !== key) waits.push(other.tail.catch(() => {}))
    }
    handoffWait = Promise.all(waits)
    handoffGate = new Promise((resolve) => { releaseHandoff = resolve })
    walletHandoffGate = handoffGate
  }
  state.pending += 1
  const prev = state.tail
  const task = (async () => {
    await prev.catch(() => {})
    if (waitForHandoff) await waitForHandoff.catch(() => {})
    if (handoffWait) await handoffWait
    console.log('[wallet] op-start ' + op)
    let timedOut = false
    let timer = null
    let error = null
    const work = (async () => {
      try {
        await handle(msg)
        console.log('[wallet] op-done ' + op)
      } catch (err) {
        error = err
        console.log('[wallet] op-fail ' + op + ' ' + (err && err.message ? err.message : err))
      }
    })()
    const watchdogMs = op === 'wallet-admin-handoff' ? 240000 : 60000
    const watchdog = new Promise((resolve) => {
      timer = setTimeout(() => {
        timedOut = true
        if (msg && typeof msg === 'object') msg.__walletTimedOut = true
        const step = walletService ? (walletService.approveStep !== 'idle' ? walletService.approveStep : walletService.joinStep) : 'no-service'
        fail(new Error('server wallet op timed out [' + step + ']'))
        resolve()
      }, watchdogMs)
    })
    await Promise.race([work, watchdog])
    if (timer) {
      clearTimeout(timer)
      timer = null
    }
    await work
    if (!timedOut && error) fail(error)
    if (releaseHandoff) {
      releaseHandoff()
      if (walletHandoffGate === handoffGate) walletHandoffGate = null
    }
  })().catch((err) => {
    if (releaseHandoff) {
      releaseHandoff()
      if (walletHandoffGate === handoffGate) walletHandoffGate = null
    }
    throw err
  })
  state.tail = task.finally(() => {
    state.pending -= 1
    if (state.pending === 0 && walletQueues.get(key) === state) walletQueues.delete(key)
  })
  state.tail.catch(() => {})
}

function enqueue(msg) {
  const op = msg && msg.op
  if (typeof op === 'string' && op.startsWith('wallet-')) {
    const fail = (err) => {
      log('wallet op failed', op, err.message)
      audit('wallet-op-failed', { op, error: shortError(err) })
      if (msg && msg.requestId) {
        send({ op: 'wallet-error', requestId: msg.requestId, error: err.message })
      }
    }
    if (WALLET_MUTATIONS.has(op)) {
      enqueueWalletMutation(msg, op, fail)
    } else {
      handle(msg).catch(fail)
    }
    return
  }

  queue = queue
    .then(() => handle(msg))
    .catch((err) => {
      log('op failed', msg && msg.op, err.message)
      if (msg && msg.op === 'authorize') audit('bridge-authorize-failed', { error: shortError(err) })
      else audit('op-failed', { op: msg && msg.op ? msg.op : '', error: shortError(err) })
      send({ op: 'error', message: err.message, clientId: msg && msg.clientId })
    })
}

const sharedDht = new DHT()
let dhtReady = null
function getCodeDht () {
  if (!dhtReady) dhtReady = sharedDht.ready().then(() => sharedDht)
  return dhtReady
}
function withTimeout (promise, ms, label) {
  return Promise.race([
    promise,
    new Promise((_, reject) => setTimeout(() => reject(new Error(label + ' timed out')), ms))
  ])
}
function codeKeyPair (prefix, code) {
  return hcrypto.keyPair(hcrypto.hash(b4a.from(prefix + String(code))))
}
async function putCode (prefix, code, payload) {
  const dht = await withTimeout(getCodeDht(), 5000, 'DHT ready')
  await withTimeout(
    dht.mutablePut(codeKeyPair(prefix, code), b4a.from(JSON.stringify(payload))),
    12000,
    'publish'
  )
}
async function getCode (prefix, code) {
  const dht = await withTimeout(getCodeDht(), 5000, 'DHT ready')
  let lastError = null
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const record = await withTimeout(
        dht.mutableGet(codeKeyPair(prefix, code).publicKey, { latest: false }),
        12000,
        'lookup'
      )
      if (!record || !record.value) throw new Error('no request found for that code')
      return JSON.parse(b4a.toString(record.value))
    } catch (err) {
      lastError = err
    }
  }
  throw lastError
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
send({ op: 'bridge-ready' })
