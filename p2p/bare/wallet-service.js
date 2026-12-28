'use strict'

// Bare-side wallet service: admin-issued wallets, holder invites, holder sends.
// Wallet bases replicate over a dedicated Hyperswarm topic so admin and holder
// phones converge on the same Autobase state.

const fs = require('bare-fs')
const path = require('bare-path')
const b4a = require('b4a')
const crypto = require('bare-crypto')
const Hyperswarm = require('hyperswarm')
const Corestore = require('corestore')
const Hypercore = require('hypercore')
const hcrypto = require('hypercore-crypto')
const DHT = require('hyperdht')
const pako = require('pako')

const { loadFloCrypto } = require('./flo-lib-bare')
const codec = require('../ledger/codec')

codec.configure({ crypto, flo: loadFloCrypto() })
const floCrypto = loadFloCrypto()

const { Wallet } = require('../ledger/wallet')

// The only account allowed to create credits and wallets.
const ADMIN_FLO_ID = 'F9MFridwyg7ZgXAsWDrxEXiepGUhTLJ3oQ'

const INVITE_PREFIX = 'ranchimall-wallet:1:'
const INVITE_V2 = 'ranchimall-wallet:2:'
const JOIN_PREFIX = 'ranchimall-join:1:'

const BACKUP_FORMAT_V2 = 'pruned-corestore-v1'
const AUTO_TRIM_STUCK_WRITER = false
const BACKUP_LIB_VERSIONS = Object.freeze({
  autobase: '7.28.2',
  corestore: '7.16.1',
  hypercore: '11.39.6',
  rocksdb: '3.19.3'
})

function sha256Hex (bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex')
}

function majorVersion (v) {
  const m = /^(\d+)/.exec(String(v || ''))
  return m ? Number(m[1]) : null
}

function checkBackupVersions (versions) {
  if (!versions || typeof versions !== 'object') {
    return { ok: false, reason: 'missing backup version metadata' }
  }
  for (const [lib, expected] of Object.entries(BACKUP_LIB_VERSIONS)) {
    const actual = versions[lib]
    if (!actual) return { ok: false, reason: `missing backup version for ${lib}` }
    const expMaj = majorVersion(expected)
    const actMaj = majorVersion(actual)
    if (expMaj === null || actMaj === null || expMaj !== actMaj) {
      return { ok: false, reason: `incompatible ${lib} version (backup=${actual}, app=${expected})` }
    }
  }
  return { ok: true }
}

function encodeManifest (manifest) {
  if (!manifest) return null
  return {
    ...manifest,
    signers: (manifest.signers || []).map((s) => ({
      ...s,
      namespace: s.namespace ? b4a.toString(b4a.from(s.namespace), 'hex') : null,
      publicKey: s.publicKey ? b4a.toString(b4a.from(s.publicKey), 'hex') : null
    }))
  }
}

function decodeManifest (manifest) {
  if (!manifest) return null
  return {
    ...manifest,
    signers: (manifest.signers || []).map((s) => ({
      ...s,
      namespace: s.namespace ? b4a.from(s.namespace, 'hex') : null,
      publicKey: s.publicKey ? b4a.from(s.publicKey, 'hex') : null
    }))
  }
}

function hasValidCorestoreFiles (files) {
  if (!Array.isArray(files) || !files.length) return false
  const rels = new Set(files.map((f) => String(f && f.path || '')))
  const hasManifest = [...rels].some((r) => r.startsWith('db/MANIFEST-'))
  const hasDataFile = [...rels].some((r) => r.endsWith('.log') || r.endsWith('.sst'))
  return rels.has('db/CURRENT') && hasManifest && hasDataFile
}

async function buildPrunedWalletBackup ({ wallet, root, meta, identity, localVersion }) {
  if (!wallet || !wallet.base || !wallet.base.local) throw new Error('wallet local core unavailable')
  const local = wallet.base.local
  const localKeyHex = local.key.toString('hex')
  const kp = local.keyPair
  if (!kp || !kp.publicKey || !kp.secretKey) throw new Error('wallet local keyPair unavailable')
  const rawSess = local.session({ valueEncoding: 'binary' })
  await rawSess.ready()
  const localBlocks = []
  try {
    for (let i = 0; i < rawSess.length; i += 1) {
      localBlocks.push(b4a.toString(await rawSess.get(i), 'base64'))
    }
  } finally {
    await rawSess.close().catch(() => {})
  }
  const otherWriters = []
  const seenWriterKeys = new Set([localKeyHex])
  if (wallet.base) {
    const writerMap = wallet.base.activeWriters && wallet.base.activeWriters.map
    if (writerMap) {
      for (const [k] of writerMap) {
        if (/^[0-9a-f]{64}$/i.test(k)) seenWriterKeys.add(k.toLowerCase())
      }
    }
    const sys = wallet.base.system
    if (sys) {
      for (const idx of sys.indexers || []) {
        if (idx && idx.key) seenWriterKeys.add(idx.key.toString('hex'))
      }
      for (const key of sys.pendingIndexers || []) {
        if (key) seenWriterKeys.add(key.toString('hex'))
      }
      for (const head of sys.heads || []) {
        if (head && head.key) seenWriterKeys.add(head.key.toString('hex'))
      }
    }
    const linearizer = wallet.base.linearizer
    if (linearizer) {
      for (const idx of linearizer.indexers || []) {
        if (idx && idx.core && idx.core.key) seenWriterKeys.add(idx.core.key.toString('hex'))
      }
      for (const node of linearizer.heads || []) {
        if (node && node.writer && node.writer.core) seenWriterKeys.add(node.writer.core.key.toString('hex'))
      }
    }
    for (const prefix of ['writers/', 'bindings/']) {
      try {
        for await (const entry of wallet.base.view.createReadStream({ gte: prefix, lt: prefix + '0' })) {
          const key = String(entry.key || '').split('/')[1]
          if (/^[0-9a-f]{64}$/i.test(key)) seenWriterKeys.add(key.toLowerCase())
        }
      } catch {}
    }
  }
  for (const key of seenWriterKeys) {
    try {
      const core = wallet.store.get({ key: b4a.from(key, 'hex'), valueEncoding: 'binary' })
      try {
        await core.ready()
        const len = Number(core.length) || 0
        if (len > 0) otherWriters.push({ key, length: len })
      } finally {
        await core.close().catch(() => {})
      }
    } catch {}
  }
  let otherFiles = []
  if (otherWriters.length) {
    const tmpDir = path.join(root, '.backup-tmp-' + Date.now() + '-' + b4a.toString(crypto.randomBytes(3), 'hex'))
    let tmpStore = null
    let aRep = null
    let bRep = null
    try {
      fs.mkdirSync(tmpDir, { recursive: true })
      tmpStore = new Corestore(tmpDir)
      await tmpStore.ready()
      aRep = wallet.store.replicate(true)
      bRep = tmpStore.replicate(false)
      const pulls = otherWriters.map(async (ow) => {
        const c = tmpStore.get({ key: b4a.from(ow.key, 'hex'), valueEncoding: 'binary' })
        try {
          await c.ready()
          await Promise.race([
            c.download({ start: 0, end: ow.length }).done(),
            new Promise((_, reject) => setTimeout(() => reject(new Error('writer snapshot timeout ' + ow.key.slice(0, 8))), 15000))
          ])
        } finally {
          await c.close().catch(() => {})
        }
      })
      aRep.pipe(bRep).pipe(aRep)
      await Promise.all(pulls)
      aRep.destroy(); aRep = null
      bRep.destroy(); bRep = null
      await tmpStore.close(); tmpStore = null
      otherFiles = readWalletBackupFiles(tmpDir)
      if (!hasValidCorestoreFiles(otherFiles)) throw new Error('pruned writer store incomplete')
    } finally {
      try { if (aRep) aRep.destroy() } catch {}
      try { if (bRep) bRep.destroy() } catch {}
      try { if (tmpStore) await tmpStore.close() } catch {}
      try { fs.rmSync(tmpDir, { recursive: true, force: true }) } catch {}
    }
  }
  return {
    v: 2,
    format: BACKUP_FORMAT_V2,
    versions: { ...BACKUP_LIB_VERSIONS },
    at: Date.now(),
    version: localVersion,
    admin: identity.floID,
    id: meta.id,
    key: meta.key,
    name: meta.name || 'Wallet',
    assetId: meta.assetId || '',
    local: {
      k: wallet.ledgerKey,
      lk: localKeyHex,
      lp: b4a.toString(kp.publicKey, 'hex'),
      ls: b4a.toString(kp.secretKey, 'hex'),
      m: encodeManifest(local.manifest),
      b: localBlocks
    },
    otherWriters,
    otherFiles
  }
}

async function restorePrunedWalletBackup ({ entry, root, walletDir, key, identity, name, attachStore, onProgress }) {
  if (!entry || entry.format !== BACKUP_FORMAT_V2) {
    throw new Error('unsupported backup format: ' + (entry && entry.format))
  }
  const compat = checkBackupVersions(entry.versions)
  if (!compat.ok) throw new Error(compat.reason)
  const local = entry.local
  if (!local || !local.k || !local.lp || !local.ls || !Array.isArray(local.b)) {
    throw new Error('invalid pruned backup local core')
  }
  if (Array.isArray(entry.otherFiles) && entry.otherFiles.length && !hasValidCorestoreFiles(entry.otherFiles)) {
    throw new Error('invalid pruned backup writer store')
  }
  const kp = {
    publicKey: b4a.from(local.lp, 'hex'),
    secretKey: b4a.from(local.ls, 'hex')
  }
  const manifest = decodeManifest(local.m)
  try { fs.rmSync(walletDir, { recursive: true, force: true }) } catch {}
  fs.mkdirSync(walletDir, { recursive: true })
  const wallet = await Wallet.open({
    dir: walletDir,
    key: b4a.from(key, 'hex'),
    identity,
    name,
    keyPair: kp,
    setup: async ({ store, base }) => {
      const core = store.get({
        keyPair: kp,
        ...(manifest ? { manifest } : {}),
        valueEncoding: 'binary'
      })
      await core.ready()
      if (core.length === 0 && local.b.length) {
        await core.append(local.b.map((b) => b4a.from(b, 'base64')))
      }
      await core.close()
      if (attachStore) attachStore(store, base)
    },
    onProgress: onProgress || null
  })
  if (Array.isArray(entry.otherFiles) && entry.otherFiles.length) {
    const tmpDir = path.join(root, '.restore-tmp-' + Date.now() + '-' + b4a.toString(crypto.randomBytes(3), 'hex'))
    let otherStore = null
    let rs1 = null
    let rs2 = null
    try {
      const written = writeWalletBackupFiles(tmpDir, entry.otherFiles)
      if (!written) throw new Error('failed to unpack writer store')
      otherStore = new Corestore(tmpDir)
      await otherStore.ready()
      rs1 = otherStore.replicate(true)
      rs2 = wallet.store.replicate(false)
      rs1.pipe(rs2).pipe(rs1)
      const expected = Array.isArray(entry.otherWriters) ? entry.otherWriters : []
      if (expected.length) {
        const downloads = expected.map(async (ow) => {
          const c = wallet.store.get({ key: b4a.from(ow.key, 'hex'), valueEncoding: 'binary' })
          try {
            await c.ready()
            if (ow.length > 0) {
              await Promise.race([
                c.download({ start: 0, end: ow.length }).done(),
                new Promise((resolve) => setTimeout(resolve, 15000))
              ])
            }
          } finally {
            await c.close().catch(() => {})
          }
        })
        await Promise.all(downloads)
      } else {
        await new Promise((resolve) => setTimeout(resolve, 500))
      }
    } finally {
      try { if (rs1) rs1.destroy() } catch {}
      try { if (rs2) rs2.destroy() } catch {}
      try { if (otherStore) await otherStore.close() } catch {}
      try { fs.rmSync(tmpDir, { recursive: true, force: true }) } catch {}
    }
  }
  await Promise.race([
    wallet.update().catch(() => {}),
    new Promise((resolve) => setTimeout(resolve, 4000))
  ])
  if (local.lk && wallet.base.local && wallet.base.local.key.toString('hex') !== local.lk) {
    await wallet.close().catch(() => {})
    throw new Error('restored local writer key mismatch')
  }
  return wallet
}

// Fixed public directory core: only the admin app opens it with the secret
// key, everyone else opens it read-only. It lets any client discover all
// wallets without a per-user invite.
const DIRECTORY_PUBLIC_KEY = b4a.from('2a8c309d8ee458e6beff72740235f503cc91a7736615f4d3c13b42a081e2fe26', 'hex')
const DIRECTORY_SECRET_KEY = b4a.from('18dad33f075b19f54f95bc01fa495d95bf654d25b2611c10c83c0fbcd4b954282a8c309d8ee458e6beff72740235f503cc91a7736615f4d3c13b42a081e2fe26', 'hex')

function safe (value) {
  return String(value).replace(/[^A-Za-z0-9._-]/g, '_')
}

function normalizeWalletSnapshot (raw) {
  if (!raw || typeof raw !== 'object') return null
  let history = []
  try { history = Array.isArray(raw.history) ? JSON.parse(JSON.stringify(raw.history)) : [] } catch { history = [] }
  return {
    at: Number(raw.at) || Date.now(),
    balance: String(raw.balance === undefined || raw.balance === null ? '0' : raw.balance),
    supply: String(raw.supply === undefined || raw.supply === null ? '0' : raw.supply),
    members: Array.isArray(raw.members) ? JSON.parse(JSON.stringify(raw.members)) : [],
    history
  }
}

function transactionIdentity (tx) {
  if (!tx || typeof tx !== 'object') return ''
  if (typeof tx.txId === 'string' && tx.txId) return 'tx:' + tx.txId
  if (typeof tx.opId === 'string' && tx.opId) return 'op:' + tx.opId
  try {
    return 'raw:' + JSON.stringify({
      type: tx.type || '',
      account: tx.account || '',
      from: tx.from || '',
      to: tx.to || '',
      amount: tx.amount || '',
      assetId: tx.assetId || '',
      nonce: tx.nonce === undefined ? null : tx.nonce,
      ts: tx.ts === undefined ? null : tx.ts
    })
  } catch {
    return ''
  }
}

function readWalletBackupFiles (dir) {
  const files = []
  const walk = (abs, rel) => {
    let names = []
    try { names = fs.readdirSync(abs) } catch { return }
    for (const name of names) {
      const full = path.join(abs, name)
      const childRel = rel ? rel + '/' + name : name
      let st = null
      try { st = fs.statSync(full) } catch { continue }
      if (st.isDirectory()) {
        walk(full, childRel)
        continue
      }
      if (childRel === 'CORESTORE' || childRel === 'db/LOCK' || childRel === 'db/LOG' || childRel.startsWith('db/LOG.')) continue
      try {
        files.push({ path: childRel, data: b4a.toString(fs.readFileSync(full), 'base64') })
      } catch {}
    }
  }
  walk(dir, '')
  return files
}

function writeWalletBackupFiles (dir, files) {
  try { fs.rmSync(dir, { recursive: true, force: true }) } catch {}
  fs.mkdirSync(dir, { recursive: true })
  let written = 0
  for (const file of files || []) {
    const rel = String(file && file.path || '').replace(/\\/g, '/')
    if (!rel || rel.startsWith('/') || rel.split('/').includes('..')) continue
    if (rel === 'CORESTORE' || rel === 'db/LOCK' || rel === 'db/LOG' || rel.startsWith('db/LOG.')) continue
    try {
      const full = path.join(dir, rel)
      fs.mkdirSync(path.dirname(full), { recursive: true })
      fs.writeFileSync(full, b4a.from(String(file.data || ''), 'base64'))
      written += 1
    } catch {}
  }
  return written
}

function cleanLabel (value, max) {
  return String(value).replace(/[<>"'`]/g, '').slice(0, max)
}

function normalizeDirectoryEntry (entry) {
  if (!entry || typeof entry !== 'object') return null
  const key = typeof entry.key === 'string' ? entry.key.toLowerCase() : ''
  if (!/^[0-9a-f]{64}$/.test(key)) return null
  return {
    t: 'wallet',
    id: String(entry.id || key).slice(0, 128),
    key,
    name: cleanLabel(entry.name || 'Wallet', 80),
    assetId: cleanLabel(entry.assetId || '', 40),
    cap: String(entry.cap || '0').slice(0, 40),
    decimals: (() => {
      const d = Number(entry.decimals)
      return Number.isInteger(d) && d >= 0 && d <= 18 ? d : 0
    })(),
    issuer: String(entry.issuer || '').slice(0, 80)
  }
}

function encode (prefix, value) {
  return prefix + b4a.toString(b4a.from(JSON.stringify(value)), 'base64')
}

function decode (prefix, code) {
  if (typeof code !== 'string' || !code.startsWith(prefix)) {
    throw new Error('invalid code')
  }
  const json = b4a.toString(b4a.from(code.slice(prefix.length), 'base64'))
  return JSON.parse(json)
}

function b64urlToBuf (value) {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/')
  return b4a.from(normalized, 'base64')
}

function decodeV2 (code) {
  const raw = b64urlToBuf(code.slice(INVITE_V2.length))
  if (raw.length < 37) throw new Error('invalid invite link')
  const exp = ((raw[32] << 24) | (raw[33] << 16) | (raw[34] << 8) | raw[35]) >>> 0
  const assetLen = raw[36]
  if (raw.length < 37 + assetLen) throw new Error('invalid invite link')
  return {
    k: b4a.toString(raw.subarray(0, 32), 'hex'),
    exp,
    a: b4a.toString(raw.subarray(37, 37 + assetLen), 'utf8')
  }
}

function readJson (file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')) } catch { return fallback }
}

function migrateLegacyWalletStore (root, identity, isAdmin, metaFile, pendingFile) {
  const legacyMetaFile = path.join(root, 'wallets.json')
  const legacyPendingFile = path.join(root, 'pending.json')
  const legacyMetas = readJson(legacyMetaFile, [])
  const legacyPending = readJson(legacyPendingFile, [])
  if (!fs.existsSync(metaFile)) {
    let migrated = []
    if (isAdmin) {
      migrated = legacyMetas.filter((m) => m && m.role !== 'holder')
    } else {
      const pendingForMe = legacyPending.filter((p) => p && p.account === identity.floID)
      const writers = new Set(pendingForMe.map((p) => p.writerKey))
      migrated = legacyMetas.filter((m) =>
        m && (m.role === 'holder' || m.role === 'allocator') &&
        (m.account === identity.floID || writers.has(m.writerKey)))
    }
    fs.writeFileSync(metaFile, JSON.stringify(migrated, null, 2))
  }
  if (!fs.existsSync(pendingFile)) {
    const mine = legacyPending.filter((p) => p && p.account === identity.floID)
    fs.writeFileSync(pendingFile, JSON.stringify(mine, null, 2))
  }
}

class WalletService {
  constructor ({ root, identity, dht = null, onProgress = null }) {
    this.root = root
    this.identity = identity
    this.isAdmin = identity.floID === ADMIN_FLO_ID
    this.metas = []
    this.opened = new Map()
    this.opening = new Map()
    this.restoring = new Map()
    this.swarms = new Map()
    this.discoveries = new Map()
    this.lastRefresh = new Map()
    this.syncVersions = new Map()
    this._lastDhtSeq = new Map()
    this.inflightOps = new Map()
    this.stallSince = new Map()
    this.lastVersionAt = new Map()
    this.lastReconnectAt = new Map()
    this.reconnecting = new Set()
    this.directoryCore = null
    this.directoryStore = null
    this.directorySwarm = null
    this.directoryDiscovery = null
    this.lastDirectoryRefresh = 0
    this.directoryReady = null
    this.directoryPublishing = null
    this.indexPublishing = null
    this.indexDirty = false
    this.directoryCache = new Map()
    this.directorySeeded = false
    this.lastAdminProfileSync = 0
    this.syncAdminProfileRunning = null
    this.adminBackupPulling = null
    this.adminHandoffRunning = null
    this._bgBackupTimer = null
    this._bgBackupDirty = new Set()
    this._bgBackupRunning = null
    this._bgBackupRunningId = null
    this._bgBackupClosing = false
    this.lastAdminBackupCheck = 0
    this.publicOpened = new Map()
    this.publicSwarms = new Map()
    this.autoJoinChecked = new Map()
    this.pendingAddRoles = new Map()
    this.dht = dht
    this._ownsDht = false
    if (!this.dht) {
      this.dht = new DHT()
      this._ownsDht = true
    }
    if (this.dht && typeof this.dht.on === 'function') {
      this.dht.on('network-change', () => {
        let nodes = null
        try { nodes = this.dht.nodes ? this.dht.nodes.length : null } catch {}
        console.log(`[wallet] dht-network-change online=${!!this.dht.online} firewalled=${!!this.dht.firewalled} nodes=${nodes}`)
      })
    }
    this.onProgress = onProgress
    this.readyPromise = null
    this.joinStep = 'idle'
    this.approveStep = 'idle'
    this.readyStep = 'idle'
    this.metaFile = path.join(root, 'wallets-' + this.identity.floID + '.json')
    this.pendingFile = path.join(root, 'pending-' + this.identity.floID + '.json')
    this.ignoredFile = path.join(root, 'ignored-' + this.identity.floID + '.json')
    this.directoryCacheFile = path.join(root, 'directory-cache.json')
    fs.mkdirSync(root, { recursive: true })
    try {
      for (const entry of JSON.parse(fs.readFileSync(this.directoryCacheFile, 'utf8'))) {
        const clean = normalizeDirectoryEntry(entry)
        if (clean) this.directoryCache.set(clean.key, clean)
      }
    } catch {}
    try { this.ignored = new Set(JSON.parse(fs.readFileSync(this.ignoredFile, 'utf8'))) } catch { this.ignored = new Set() }
    migrateLegacyWalletStore(root, this.identity, this.isAdmin, this.metaFile, this.pendingFile)
    try { this.pending = JSON.parse(fs.readFileSync(this.pendingFile, 'utf8')) } catch { this.pending = [] }
  }

  async ready () {
    if (this.readyPromise) return this.readyPromise
    this.readyPromise = (async () => {
      this.readyStep = 'read'
      try {
        this.metas = JSON.parse(fs.readFileSync(this.metaFile, 'utf8'))
      } catch {
        this.metas = []
      }
      const seen = new Set()
      const unique = this.metas.filter((m) => {
        if (!m || seen.has(m.id)) return false
        seen.add(m.id)
        return true
      })
      if (unique.length !== this.metas.length) {
        this.metas = unique
        this.save()
      }
      this.rememberOwnDirectoryEntries()

      try {
        await this.initDirectory()
        if (this.isAdmin) {
          // Pull a profile first so a fresh admin device gets the old wallet
          // list before it publishes its own directory state.
          try {
            await Promise.race([
              this.syncAdminProfile({ force: true }),
              new Promise((resolve) => setTimeout(resolve, 5000))
            ])
          } catch {}
          if (this.metas.length) {
            await this.publishDirectory()
            this.publishBalanceIndex().catch(() => {})
            this.promoteIndexers().catch(() => {})
          }
        }
      } catch {}
      return this
    })()
    return this.readyPromise
  }

  save () {
    fs.writeFileSync(this.metaFile, JSON.stringify(this.metas, null, 2))
  }

  savePending () {
    try { fs.writeFileSync(this.pendingFile, JSON.stringify(this.pending || [], null, 2)) } catch {}
  }

  saveIgnored () {
    try { fs.writeFileSync(this.ignoredFile, JSON.stringify([...this.ignored], null, 2)) } catch {}
  }

  unignore (key) {
    if (!key || !this.ignored.has(key)) return
    this.ignored.delete(key)
    this.saveIgnored()
  }

  async bareAddRequest (from, payload) {
    const key = String(payload.walletKey || '')
    if (!/^[0-9a-f]{64}$/i.test(key)) return null
    if (this.ignored && this.ignored.has(key)) return null
    const meta = this.metas.find((m) => m.key === key)
    if (meta && meta.approved) return null
    const requestedRole = payload.role === 'allocator' ? 'allocator' : 'holder'
    let pending = (this.pending || []).find((p) => p.id === key)
    const incomingDecimals = Number(payload.decimals)
    const pendingDecimals = Number.isInteger(incomingDecimals) && incomingDecimals >= 0 && incomingDecimals <= 18
      ? incomingDecimals
      : (pending && Number.isInteger(pending.decimals) ? pending.decimals : (meta && Number.isInteger(meta.decimals) ? meta.decimals : 0))
    if (meta && meta.writerKey && meta.writerSecret) {
      if (!pending || pending.writerKey !== meta.writerKey) {
        if (!pending) {
          pending = { id: key }
          this.pending.push(pending)
        }
        pending.name = meta.name || payload.name || 'Wallet'
        pending.assetId = meta.assetId || payload.assetId || ''
        pending.decimals = pendingDecimals
        pending.role = requestedRole
        pending.writerKey = meta.writerKey
        pending.writerSecret = meta.writerSecret
        pending.account = this.identity.floID
        this.savePending()
      }
    } else if (!pending) {
      const kp = hcrypto.keyPair()
      const writerKey = Hypercore.key({
        version: 1,
        signers: [{ publicKey: kp.publicKey }]
      }).toString('hex')
      pending = {
        id: key,
        name: payload.name || 'Wallet',
        assetId: payload.assetId || '',
        decimals: pendingDecimals,
        role: requestedRole,
        writerKey,
        writerSecret: b4a.toString(kp.secretKey, 'hex'),
        account: this.identity.floID
      }
      this.pending.push(pending)
      this.savePending()
    }
    if (pending.role !== requestedRole) pending.role = requestedRole
    const account = this.identity.floID
    const pubKey = this.identity.pubKey
    const bindingSig = codec.signBinding(key, account, pubKey, pending.writerKey, this.identity.privKey)
    const request = encode(JOIN_PREFIX, {
      k: key,
      w: pending.writerKey,
      a: account,
      p: pubKey,
      s: bindingSig,
      n: pending.assetId
    })
    return { op: 'join-response', request }
  }

  joinRequestAccount (code) {
    const join = decode(JOIN_PREFIX, code)
    return codec.verifyBinding(join.k, join.a, join.p, join.w, join.s) ? join.a : null
  }

  _prunePendingAddRoles () {
    const now = Date.now()
    for (const [key, rec] of this.pendingAddRoles) {
      if (!rec || now - rec.at > 10 * 60 * 1000) this.pendingAddRoles.delete(key)
    }
  }

  noteAddRole (walletId, account, role) {
    if (role !== 'holder' && role !== 'allocator') role = 'holder'
    if (role === 'allocator' && !this.isAdmin) throw new Error('only the issuer can add an allocator')
    if (!account || typeof account !== 'string') throw new Error('account required')
    const meta = this.getMeta(walletId)
    this._prunePendingAddRoles()
    this.pendingAddRoles.set(meta.key + ':' + account, { role, at: Date.now() })
    return { ok: true, role }
  }

  _takeAddRole (walletKey, account) {
    this._prunePendingAddRoles()
    const key = walletKey + ':' + account
    const rec = this.pendingAddRoles.get(key)
    this.pendingAddRoles.delete(key)
    return rec && rec.role === 'allocator' ? 'allocator' : 'holder'
  }

  async bareJoinResponse (from, payload) {
    if (typeof payload.request !== 'string') return null
    let joinKey = null
    try { joinKey = decode(JOIN_PREFIX, payload.request).k } catch {}
    const role = joinKey ? this._takeAddRole(joinKey, from) : 'holder'
    const result = await this.approve(payload.request, { role })
    return { op: 'approved', walletKey: result.id }
  }

  async bareApproved (from, payload) {
    const key = String(payload.walletKey || '')
    const pending = (this.pending || []).find((p) => p.id === key)
    if (!pending) return false
    const st = await this.stateByKey(pending.id, pending.assetId, pending.name, pending.writerKey, pending.writerSecret)
    if (!st || !(st.members || []).some((m) => m.account === this.identity.floID)) return false
    await this.closePublicWallet(key)
    this.pending = (this.pending || []).filter((p) => p.id !== key)
    this.savePending()
    return true
  }

  async attachStore (store, base) {
    if (!base.key) return
    const id = base.key.toString('hex')
    if (this.swarms.has(id)) return
    const topic = base.discoveryKey || hcrypto.discoveryKey(base.key)
    // Each wallet swarm must own its DHT. Hyperswarm.destroy() destroys the
    // supplied DHT unconditionally, so sharing the engine DHT here meant any
    // wallet reconnect/close killed the messaging engine and all other wallets.
    const swarm = new Hyperswarm()
    swarm.on('connection', (conn) => {
      const peer = conn.remotePublicKey ? conn.remotePublicKey.toString('hex').slice(0, 16) : '?'
      console.log(`[wallet] connect ${id.slice(0, 8)} peer=${peer}`)
      conn.on('error', (err) => console.log(`[wallet] peer-error ${id.slice(0, 8)} peer=${peer} ${err && err.message ? err.message : err}`))
      conn.on('close', () => console.log(`[wallet] disconnect ${id.slice(0, 8)} peer=${peer}`))
      store.replicate(conn)
    })
    const discovery = swarm.join(topic, { server: true, client: true })
    discovery.flushed().catch(() => {})
    this.swarms.set(id, swarm)
    this.discoveries.set(id, discovery)
  }

  async attachReplication (wallet) {
    return this.attachStore(wallet.store, wallet.base)
  }

  async initDirectory () {
    if (this.directoryReady) return this.directoryReady
    this.directoryReady = (async () => {
      const store = new Corestore(path.join(this.root, 'public-directory'))
      const manifest = { version: 1, signers: [{ publicKey: DIRECTORY_PUBLIC_KEY }] }
      const options = { name: 'wallets', key: DIRECTORY_PUBLIC_KEY, manifest }
      if (this.isAdmin) {
        options.keyPair = { publicKey: DIRECTORY_PUBLIC_KEY, secretKey: DIRECTORY_SECRET_KEY }
      }
      const core = store.get(options)
      await core.ready()
      // Each wallet swarm must own its DHT. Hyperswarm.destroy() destroys the
    // supplied DHT unconditionally, so sharing the engine DHT here meant any
    // wallet reconnect/close killed the messaging engine and all other wallets.
    const swarm = new Hyperswarm()
      swarm.on('connection', (conn) => core.replicate(conn))
      const discovery = swarm.join(core.discoveryKey, { server: true, client: true })
      discovery.flushed().catch(() => {})
      this.directoryStore = store
      this.directoryCore = core
      this.directorySwarm = swarm
      this.directoryDiscovery = discovery
      return core
    })().catch((err) => {
      this.directoryReady = null
      throw err
    })
    return this.directoryReady
  }

  refreshDirectoryDiscovery () {
    const swarm = this.directorySwarm
    const discovery = this.directoryDiscovery
    if (!swarm || !discovery) return
    if (swarm.connections.size > 0) return
    if (Date.now() - this.lastDirectoryRefresh < 5000) return
    this.lastDirectoryRefresh = Date.now()
    discovery.refresh({ client: true, server: true }).catch(() => {})
  }

  async directoryEntries (fresh = true) {
    const core = await this.initDirectory()
    this.refreshDirectoryDiscovery()
    if (fresh) {
      await Promise.race([
        core.update().catch(() => {}),
        new Promise((resolve) => setTimeout(resolve, 900))
      ])
    }
    const out = []
    const seen = new Set()
    for await (const block of core.createReadStream({ live: false })) {
      try {
        const text = b4a.toString(block)
        if (text.startsWith('{"t":"profile"')) continue
        const entry = JSON.parse(text)
        const clean = normalizeDirectoryEntry(entry)
        if (!clean || seen.has(clean.key)) continue
        seen.add(clean.key)
        out.push(clean)
      } catch {}
    }
    for (const entry of this.directoryCache.values()) {
      if (!entry || seen.has(entry.key)) continue
      seen.add(entry.key)
      out.push(entry)
    }
    return out
  }

  rememberOwnDirectoryEntries () {
    let changed = false
    for (const meta of this.metas) {
      if (!meta || !meta.key) continue
      const entry = normalizeDirectoryEntry({
        id: meta.id || meta.key,
        key: meta.key,
        name: meta.name || 'Wallet',
        assetId: meta.assetId || '',
        cap: meta.cap || '0',
        decimals: Number.isInteger(meta.decimals) ? meta.decimals : 0,
        issuer: meta.issuer || ADMIN_FLO_ID
      })
      if (!entry) continue
      const prev = this.directoryCache.get(entry.key)
      if (!prev || JSON.stringify(prev) !== JSON.stringify(entry)) {
        this.directoryCache.set(entry.key, entry)
        changed = true
      }
    }
    if (changed) this.saveDirectoryCache()
  }

  saveDirectoryCache () {
    try {
      fs.writeFileSync(this.directoryCacheFile, JSON.stringify([...this.directoryCache.values()], null, 2))
    } catch (err) {
      console.log('[wallet] directory cache save failed ' + (err && err.message ? err.message : err))
    }
  }

  async seedDirectoryEntries (entries) {
    if (!Array.isArray(entries) || !entries.length) return { added: 0 }
    let added = 0
    for (const raw of entries.slice(0, 2000)) {
      const entry = normalizeDirectoryEntry(raw)
      if (!entry) continue
      const prev = this.directoryCache.get(entry.key)
      if (!prev) {
        this.directoryCache.set(entry.key, entry)
        added += 1
      }
    }
    if (added) this.saveDirectoryCache()
    this.directorySeeded = true
    return { added }
  }

  async exportDirectoryEntries (limit = 500) {
    const entries = await this.directoryEntries(false)
    return entries.slice(0, limit)
  }

  async publishDirectory () {
    if (!this.isAdmin) return
    if (this.directoryPublishing) return this.directoryPublishing
    this.directoryPublishing = (async () => {
      const core = await this.initDirectory()
      await Promise.race([
        core.update().catch(() => {}),
        new Promise((resolve) => setTimeout(resolve, 500))
      ])
      const known = new Set()
      for await (const block of core.createReadStream({ live: false })) {
        try {
          const text = b4a.toString(block)
          if (text.startsWith('{"t":"profile"')) continue
          const entry = JSON.parse(text)
          if (entry && entry.key) known.add(entry.key)
        } catch {}
      }
      for (const meta of this.metas) {
        if (!meta || !meta.key || known.has(meta.key)) continue
        try {
          await core.append(JSON.stringify({
            t: 'wallet',
            id: meta.id,
            key: meta.key,
            name: meta.name,
            assetId: meta.assetId,
            cap: meta.cap,
            decimals: Number.isInteger(meta.decimals) ? meta.decimals : 0,
            issuer: this.identity.floID
          }))
          known.add(meta.key)
        } catch {}
      }
    })().finally(() => { this.directoryPublishing = null })
    return this.directoryPublishing
  }

  async attachPublicStore (store, base) {
    if (!base.key) return
    const id = base.key.toString('hex')
    if (this.publicSwarms.has(id)) return
    const topic = base.discoveryKey || hcrypto.discoveryKey(base.key)
    // Each wallet swarm must own its DHT. Hyperswarm.destroy() destroys the
    // supplied DHT unconditionally, so sharing the engine DHT here meant any
    // wallet reconnect/close killed the messaging engine and all other wallets.
    const swarm = new Hyperswarm()
    swarm.on('connection', (conn) => {
      const peer = conn.remotePublicKey ? conn.remotePublicKey.toString('hex').slice(0, 16) : '?'
      console.log(`[wallet] connect ${id.slice(0, 8)} peer=${peer}`)
      conn.on('error', (err) => console.log(`[wallet] peer-error ${id.slice(0, 8)} peer=${peer} ${err && err.message ? err.message : err}`))
      conn.on('close', () => console.log(`[wallet] disconnect ${id.slice(0, 8)} peer=${peer}`))
      store.replicate(conn)
    })
    const discovery = swarm.join(topic, { server: true, client: true })
    discovery.flushed().catch(() => {})
    this.publicSwarms.set(id, swarm)
  }

  async closePublicWallet (key) {
    try {
      const wallet = this.publicOpened.get(key)
      if (wallet) {
        this.publicOpened.delete(key)
        await wallet.close()
      }
    } catch {}
    try {
      const swarm = this.publicSwarms.get(key)
      if (swarm) {
        this.publicSwarms.delete(key)
        await swarm.destroy()
      }
    } catch {}
  }

  async openPublicWallet (entry) {
    const key = entry.key
    if (this.publicOpened.has(key)) return this.publicOpened.get(key)
    // Lookup and auto-join can ask at once; open only once.
    if (!this.publicOpening) this.publicOpening = new Map()
    if (!this.publicOpening.has(key)) {
      this.publicOpening.set(key, this._openPublicWallet(entry).finally(() => this.publicOpening.delete(key)))
    }
    return this.publicOpening.get(key)
  }

  async _openPublicWallet (entry) {
    const key = entry.key
    const wallet = await Wallet.open({
      dir: path.join(this.root, 'pub-' + key.slice(0, 16)),
      key: b4a.from(key, 'hex'),
      identity: this.identity,
      name: entry.name || 'Wallet',
      setup: ({ store, base }) => this.attachPublicStore(store, base),
      onProgress: this.onProgress ? (step) => this.onProgress(step) : null
    })
    this.publicOpened.set(key, wallet)
    return wallet
  }

  /** Keep a read-only copy of every listed token and seed it to other phones. */
  async syncDirectoryReplicas () {
    if (this.isAdmin || this._replicaSync) return 0
    this._replicaSync = true
    try {
      const entries = await this.directoryEntries()
      const own = new Set(this.metas.map((m) => m.key))
      const queue = entries.filter((e) => e && e.key && !own.has(e.key))
      let opened = 0
      const worker = async () => {
        while (queue.length) {
          const entry = queue.shift()
          try {
            const isNew = !this.publicOpened.has(entry.key)
            const wallet = await this.openPublicWallet(entry)
            await Promise.race([
              wallet.update().catch(() => {}),
              new Promise((resolve) => setTimeout(resolve, 1200))
            ])
            if (isNew) {
              await Promise.race([
                wallet.history(null).catch(() => {}),
                new Promise((resolve) => setTimeout(resolve, 1000))
              ])
              opened += 1
            }
          } catch (err) {
            console.log(`[wallet] replica sync failed ${String(entry.key).slice(0, 8)} ${err && err.message ? err.message : err}`)
          }
        }
      }
      await Promise.all(Array.from({ length: Math.min(2, queue.length) }, () => worker()))
      return opened
    } finally {
      this._replicaSync = false
    }
  }

  async resolveDirectoryEntry (entry) {
    const meta = this.metas.find((m) => m.key === entry.key)
    if (meta) return this.openMeta(meta)
    return this.openPublicWallet(entry)
  }

  async directoryDebug () {
    try {
      const core = await this.initDirectory()
      const latestIndex = await this.latestBalanceIndex()
      return {
        isAdmin: this.isAdmin,
        length: core.length,
        writable: !!core.writable,
        swarm: !!this.directorySwarm,
        discovery: !!this.directoryDiscovery,
        connections: this.directorySwarm ? this.directorySwarm.connections.size : null,
        dhtOnline: !!(this.dht && this.dht.online),
        entries: (await this.directoryEntries(false)).length,
        cachedEntries: this.directoryCache.size,
        directorySeeded: this.directorySeeded,
        indexAt: latestIndex ? latestIndex.at : null,
        indexWallets: latestIndex ? (latestIndex.wallets || []).length : 0,
        indexDebug: latestIndex ? latestIndex.debug : null,
        indexPublishing: !!this.indexPublishing,
        indexDirty: this.indexDirty,
        indexError: this.indexError || null
      }
    } catch (err) {
      return { error: err.message }
    }
  }

  async latestBalanceIndex () {
    const core = await this.initDirectory()
    this.refreshDirectoryDiscovery()
    await Promise.race([
      core.update().catch(() => {}),
      new Promise((resolve) => setTimeout(resolve, 900))
    ])
    let latest = null
    for (let i = core.length - 1; i >= 0 && !latest; i -= 1) {
      try {
        const block = await core.get(i, { timeout: 3000 })
        if (!block || !block.length) continue
        const text = b4a.toString(block)
        if (!text.startsWith('{"t":"index"')) continue
        const entry = JSON.parse(text)
        if (entry && entry.t === 'index') latest = entry
      } catch {}
    }
    return latest
  }

  async buildBalanceIndex () {
    const wallets = []
    const debug = { metas: this.metas.length, errors: [] }
    for (const meta of this.metas) {
      try {
        const wallet = this.opened.get(meta.id) || await this.openMeta(meta)
        await Promise.race([
          wallet.update().catch(() => {}),
          new Promise((resolve) => setTimeout(resolve, 800))
        ])
        const balances = new Map()
        const localHistory = await wallet.history(null)
        const snapshot = meta.snapshot && Array.isArray(meta.snapshot.history) && meta.snapshot.history.length
          ? meta.snapshot
          : null
        const history = localHistory && localHistory.length ? localHistory : (snapshot ? snapshot.history : [])
        for (const tx of history || []) {
          if (!tx || typeof tx.type !== 'string') continue
          const amount = BigInt(tx.amount || '0')
          if (tx.type === 'ISSUE' && tx.to) {
            balances.set(tx.to, (balances.get(tx.to) || 0n) + amount)
          } else if (tx.type === 'TRANSFER' && tx.from && tx.to) {
            balances.set(tx.from, (balances.get(tx.from) || 0n) - amount)
            balances.set(tx.to, (balances.get(tx.to) || 0n) + amount)
          }
        }
        const clean = {}
        for (const [account, balance] of balances) {
          if (balance > 0n) clean[account] = balance.toString()
        }
        if (!Object.keys(clean).length) continue
        let supply = '0'
        try { supply = await wallet.supply() } catch {}
        if (snapshot && !(localHistory && localHistory.length) && snapshot.supply !== undefined) supply = snapshot.supply
        let members = []
        try { members = (await wallet.members()).map((m) => m.account) } catch {}
        if ((!members || !members.length) && snapshot && Array.isArray(snapshot.members)) {
          members = snapshot.members.map((m) => typeof m === 'string' ? m : m && m.account).filter(Boolean)
        }
        wallets.push({
          id: meta.id,
          key: meta.key,
          name: meta.name,
          assetId: meta.assetId,
          cap: meta.cap,
          decimals: Number.isInteger(meta.decimals) ? meta.decimals : await wallet.decimals().catch(() => 0),
          supply,
          members,
          balances: clean
        })
      } catch (err) {
        this.indexError = err.message
        debug.errors.push((meta.name || meta.id || 'wallet') + ': ' + err.message)
      }
    }
    return { t: 'index', at: Date.now(), wallets, debug }
  }

  async publishBalanceIndex () {
    if (!this.isAdmin) return
    if (this.indexPublishing) {
      this.indexDirty = true
      return this.indexPublishing
    }
    this.indexPublishing = (async () => {
      const core = await this.initDirectory()
      do {
        this.indexDirty = false
        const index = await this.buildBalanceIndex()
        try {
          const fingerprint = JSON.stringify(index.wallets)
          if (fingerprint !== this._lastIndexFingerprint) {
            await core.append(JSON.stringify(index))
            this._lastIndexFingerprint = fingerprint
          }
          this.indexError = null
        } catch (err) {
          this.indexError = err.message
        }
      } while (this.indexDirty)
    })().finally(() => { this.indexPublishing = null })
    return this.indexPublishing
  }

  _rememberDhtSeq (publicKey, seq) {
    if (!publicKey || !Number.isFinite(seq) || seq <= 0) return
    const key = b4a.toString(publicKey, 'hex')
    const prev = this._lastDhtSeq.get(key) || 0
    if (seq > prev) this._lastDhtSeq.set(key, seq)
  }

  _knownDhtSeq (publicKey, extraSeq = 0) {
    const key = publicKey ? b4a.toString(publicKey, 'hex') : ''
    const cached = key ? (this._lastDhtSeq.get(key) || 0) : 0
    return Math.max(cached, Number.isFinite(extraSeq) ? extraSeq : 0)
  }

  async _fetchMutableRecord (keyPair, options = {}) {
    const dht = await this.getDht()
    const timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : 3500
    const queryOpts = {}
    if (Number.isFinite(options.seq) && options.seq > 0) queryOpts.seq = options.seq
    const record = await Promise.race([
      dht.mutableGet(keyPair.publicKey, queryOpts),
      new Promise((resolve) => setTimeout(() => resolve(null), timeoutMs))
    ])
    if (record && Number.isFinite(record.seq)) {
      this._rememberDhtSeq(keyPair.publicKey, record.seq)
    }
    return record
  }

  async publishChunkedDht (keyPair, bytes, options = {}) {
    if (!bytes || !bytes.length) return null
    const startedAt = Date.now()
    const dht = await this.getDht()
    const chunkSize = 900
    const leaves = []
    for (let i = 0; i < bytes.length; i += chunkSize) {
      const chunk = bytes.subarray(i, Math.min(i + chunkSize, bytes.length))
      leaves.push(b4a.concat([b4a.from([0x4c]), chunk]))
    }
    const concurrency = 12
    const putWithRetry = async (payload) => {
      let lastErr = null
      for (let attempt = 0; attempt < 3; attempt += 1) {
        try {
          const res = await Promise.race([
            dht.immutablePut(payload),
            new Promise((_, reject) => setTimeout(() => reject(new Error('immutablePut timeout')), 25000))
          ])
          if (res && res.hash) return res
        } catch (err) {
          lastErr = err
        }
        if (attempt < 2) await new Promise((resolve) => setTimeout(resolve, 400 * (attempt + 1)))
      }
      throw lastErr || new Error('immutablePut failed')
    }
    const putAll = async (items) => {
      const out = new Array(items.length)
      let nextIdx = 0
      const workers = Math.min(concurrency, items.length)
      await Promise.all(Array.from({ length: workers }, async () => {
        while (true) {
          const idx = nextIdx
          nextIdx += 1
          if (idx >= items.length) return
          const result = await putWithRetry(items[idx])
          out[idx] = b4a.toString(result.hash, 'hex')
        }
      }))
      return out
    }
    let hashes = await putAll(leaves)
    const leafCount = hashes.length
    const maxChildren = 14
    while (hashes.length > 1) {
      const nodes = []
      for (let i = 0; i < hashes.length; i += maxChildren) {
        const group = hashes.slice(i, i + maxChildren)
        nodes.push(b4a.concat([b4a.from([0x4e]), b4a.from(JSON.stringify(group))]))
      }
      hashes = await putAll(nodes)
    }
    const root = hashes[0]
    const headerValue = {
      v: 2,
      at: Date.now(),
      root,
      length: bytes.length,
      sha256: sha256Hex(bytes)
    }
    if (options && Number.isFinite(options.version)) headerValue.version = options.version
    const header = b4a.from(JSON.stringify(headerValue))
    if (header.length > 1000) throw new Error('DHT header too large')
    const minSeq = this._knownDhtSeq(keyPair.publicKey, Number(options.minSeq) || 0)
    let current = await this._fetchMutableRecord(keyPair, { seq: minSeq > 0 ? minSeq : 0, timeoutMs: 8000 })
    if (!current && minSeq === 0) {
      current = await this._fetchMutableRecord(keyPair, { timeoutMs: 8000 })
    }
    const currentSeq = current && Number.isFinite(current.seq) ? current.seq : 0
    const seq = Math.max(currentSeq, minSeq) + 1
    const putResult = await dht.mutablePut(keyPair, header, { seq })
    this._rememberDhtSeq(keyPair.publicKey, seq)
    const ms = Date.now() - startedAt
    console.log(`[wallet] dht-put seq=${seq} currentSeq=${currentSeq} minSeq=${minSeq} chunks=${leafCount} closest=${putResult && putResult.closestNodes ? putResult.closestNodes.length : 0} ms=${ms}`)
    return { chunks: leafCount, headerBytes: header.length, length: bytes.length, seq, header }
  }

  async fetchChunkedDht (keyPair, options = {}) {
    const startedAt = Date.now()
    const log = options && options.log
    let fetchedNodes = 0
    try {
      const dht = await this.getDht()
      const record = await this._fetchMutableRecord(keyPair, { timeoutMs: 6000 })
      if (!record || !record.value) {
        if (log) console.log(`[wallet] dht-fetch ${log} miss=no-header ms=${Date.now() - startedAt}`)
        return null
      }
      let header = null
      try { header = JSON.parse(b4a.toString(record.value)) } catch {}
      if (!header) {
        if (log) console.log(`[wallet] dht-fetch ${log} miss=bad-header ms=${Date.now() - startedAt}`)
        return null
      }

      const getImmutable = async (hash, timeoutMs = 5000) => {
        const key = b4a.from(hash, 'hex')
        for (let attempt = 0; attempt < 3; attempt += 1) {
          const node = await Promise.race([
            dht.immutableGet(key).catch(() => null),
            new Promise((resolve) => setTimeout(() => resolve(null), timeoutMs))
          ])
          if (node && node.value && node.value.length) return node.value
          if (attempt < 2) await new Promise((resolve) => setTimeout(resolve, 250 * (attempt + 1)))
        }
        return null
      }

      // Legacy flat chunk list (0.8.x).
      if (Array.isArray(header.chunks) && typeof header.length === 'number') {
        const parts = []
        let total = 0
        for (const hash of header.chunks) {
          if (!/^[0-9a-f]{64}$/i.test(String(hash))) return null
          const val = await getImmutable(hash)
          if (!val) {
            if (log) console.log(`[wallet] dht-fetch ${log} miss=legacy-chunk ms=${Date.now() - startedAt}`)
            return null
          }
          parts.push(val)
          total += val.length
          fetchedNodes += 1
        }
        if (total !== header.length) return null
        if (log) console.log(`[wallet] dht-fetch ${log} ok bytes=${total} nodes=${fetchedNodes} seq=${record.seq || 0} ms=${Date.now() - startedAt}`)
        return b4a.concat(parts)
      }

      if (header.v !== 2 || !/^[0-9a-f]{64}$/i.test(String(header.root || ''))) {
        if (log) console.log(`[wallet] dht-fetch ${log} miss=bad-v2-header ms=${Date.now() - startedAt}`)
        return null
      }
      const concurrency = 16
      let active = 0
      const queue = []
      const acquire = () => new Promise((resolve) => {
        if (active < concurrency) {
          active += 1
          resolve()
        } else {
          queue.push(resolve)
        }
      })
      const release = () => {
        const next = queue.shift()
        if (next) next()
        else active -= 1
      }
      const getNode = async (hash) => {
        await acquire()
        try {
          const val = await getImmutable(hash, 6000)
          if (!val) throw new Error('missing DHT chunk ' + String(hash).slice(0, 8))
          fetchedNodes += 1
          return val
        } finally {
          release()
        }
      }
      const walk = async (hash, depth) => {
        if (depth > 32) throw new Error('DHT tree too deep')
        const value = await getNode(hash)
        const tag = value[0]
        if (tag === 0x4c) return value.subarray(1)
        if (tag === 0x4e) {
          let children = null
          try { children = JSON.parse(b4a.toString(value.subarray(1))) } catch {}
          if (!Array.isArray(children)) throw new Error('invalid DHT tree node')
          const chunks = await Promise.all(children.map((child) => walk(child, depth + 1)))
          return b4a.concat(chunks)
        }
        throw new Error('invalid DHT chunk tag')
      }
      const data = await walk(header.root, 0)
      if (data.length !== header.length) {
        if (log) console.log(`[wallet] dht-fetch ${log} miss=incomplete length-mismatch got=${data.length} want=${header.length} ms=${Date.now() - startedAt}`)
        return null
      }
      if (header.sha256 && sha256Hex(data) !== header.sha256) {
        if (log) console.log(`[wallet] dht-fetch ${log} miss=corrupt hash-mismatch ms=${Date.now() - startedAt}`)
        return null
      }
      if (log) console.log(`[wallet] dht-fetch ${log} ok bytes=${data.length} nodes=${fetchedNodes} seq=${record.seq || 0} ms=${Date.now() - startedAt}`)
      return data
    } catch (err) {
      if (log) console.log(`[wallet] dht-fetch ${log} fail=${err && err.message ? err.message : err} nodes=${fetchedNodes} ms=${Date.now() - startedAt}`)
      return null
    }
  }

  async fetchChunkedDhtRecord (keyPair, options = {}) {
    try {
      const record = await this._fetchMutableRecord(keyPair, options)
      if (!record || !record.value) return null
      const header = JSON.parse(b4a.toString(record.value))
      return { header, seq: Number.isFinite(record.seq) ? record.seq : 0 }
    } catch { return null }
  }

  async fetchChunkedDhtHeader (keyPair, options = {}) {
    const rec = await this.fetchChunkedDhtRecord(keyPair, options)
    return rec ? rec.header : null
  }

  async _verifyAdminRestoreReady (meta, wallet) {
    if (!wallet || !wallet.base) return { ok: false, reason: 'no-wallet' }
    const local = wallet.base.local
    if (!local) return { ok: false, reason: 'no-local-writer' }
    const localKey = local.key ? local.key.toString('hex') : ''
    if (meta.writerKey && localKey && localKey !== meta.writerKey) {
      return { ok: false, reason: 'writer-key-mismatch' }
    }
    await Promise.race([
      local.update().catch(() => {}),
      new Promise((resolve) => setTimeout(resolve, 500))
    ])
    await Promise.race([
      wallet.update().catch(() => {}),
      new Promise((resolve) => setTimeout(resolve, 1500))
    ])
    const initialized = wallet.base.view ? await wallet.base.view.get('meta/initialized').catch(() => null) : null
    if (!initialized || !initialized.value) return { ok: false, reason: 'ledger-not-initialized' }
    const localLength = Number(local.length) || 0
    if (localLength <= 0) return { ok: false, reason: 'writer-empty' }
    const expectedWriterLength = Number(meta.writerLength) || 0
    if (expectedWriterLength > 0 && localLength < expectedWriterLength) {
      return { ok: false, reason: 'writer-incomplete', localLength, expectedWriterLength }
    }
    const viewVersion = Number(wallet.base.view && wallet.base.view.version) || 0
    const expectedViewVersion = Number(meta.ledgerVersion) || 0
    if (expectedViewVersion > 0 && viewVersion < expectedViewVersion) {
      return { ok: false, reason: 'view-incomplete', viewVersion, expectedViewVersion }
    }
    const snapshot = meta.snapshot ? normalizeWalletSnapshot(meta.snapshot) : null
    if (!snapshot && expectedWriterLength === 0 && expectedViewVersion === 0) {
      return { ok: false, reason: 'restore-unverifiable' }
    }
    const localHistory = await wallet.history(null).catch(() => [])
    let localMembers = []
    try { localMembers = await wallet.members() } catch {}
    if (snapshot) {
      const localIds = new Set()
      for (const tx of localHistory || []) {
        const id = transactionIdentity(tx)
        if (id) localIds.add(id)
      }
      const snapshotTxs = snapshot.history || []
      for (const tx of snapshotTxs) {
        const id = transactionIdentity(tx)
        if (id && !localIds.has(id)) {
          return { ok: false, reason: 'history-incomplete', missing: id }
        }
      }
      if (snapshotTxs.length && localLength <= 1) {
        return { ok: false, reason: 'writer-history-missing', localLength }
      }
      const localAccounts = new Set((localMembers || [])
        .map((m) => typeof m === 'string' ? m : m && m.account)
        .filter(Boolean))
      for (const member of snapshot.members || []) {
        const account = typeof member === 'string' ? member : member && member.account
        if (account && !localAccounts.has(account)) {
          return { ok: false, reason: 'members-incomplete', missing: account }
        }
      }
    }
    return { ok: true, localLength, viewVersion }
  }

  async restoreAdminWalletsFromPeers () {
    if (!this.isAdmin) return { restored: 0 }
    let restored = 0
    for (const meta of this.metas) {
      if (!meta.needsBackup) continue
      const label = String(meta.name || meta.id).slice(0, 24)
      try {
        const wallet = this.opened.get(meta.id) || await this.openMeta(meta)
        await Promise.race([
          wallet.update().catch(() => {}),
          new Promise((resolve) => setTimeout(resolve, 1500))
        ])
        const verification = await this._verifyAdminRestoreReady(meta, wallet)
        if (!verification.ok) {
          console.log(`[wallet] restore incomplete ${label} reason=${verification.reason}`)
          continue
        }
        delete meta.imported
        meta.needsBackup = false
        meta.ledgerVersion = Math.max(Number(meta.ledgerVersion) || 0, verification.viewVersion)
        meta.writerLength = Math.max(Number(meta.writerLength) || 0, verification.localLength)
        meta.backedUpViewVersion = verification.viewVersion
        try { this.save() } catch {}
        restored += 1
        console.log(`[wallet] restored from peers ${label} version=${meta.ledgerVersion} writer=${meta.writerLength}`)
      } catch (err) {
        console.log(`[wallet] peer restore failed ${label} ${err && err.message ? err.message : err}`)
      }
    }
    return { restored }
  }

  scheduleAdminBackup () {
    // Admin profile and token ledgers are replicated through peers now.
  }

  async handoffAdminWallets () {
    if (!this.isAdmin) return { ok: false, admin: false }
    if (this.adminHandoffRunning) {
      if (this._handoffProgress) this.onProgress?.(this._handoffProgress)
      return this.adminHandoffRunning
    }
    if (this._bgBackupTimer) {
      clearTimeout(this._bgBackupTimer)
      this._bgBackupTimer = null
    }
    this._bgBackupDirty.clear()
    const report = (step) => {
      this._handoffProgress = step
      this.onProgress?.(step)
    }
    this.adminHandoffRunning = (async () => {
      let failed = 0
      const wallets = []
      const total = this.metas.length
      report('admin-handoff-start ' + total)
      for (let i = 0; i < total; i += 1) {
        const meta = this.metas[i]
        report(`admin-handoff-wallet ${i + 1}/${total} ${meta.name || 'Token'}`)
        try {
          const wallet = this.opened.get(meta.id) || await this.openMeta(meta)
          await Promise.race([
            wallet.update().catch(() => {}),
            new Promise((resolve) => setTimeout(resolve, 1500))
          ])
          wallets.push({ name: meta.name || meta.id, published: true, needsBackup: !!meta.needsBackup, missing: false, failed: false })
        } catch (err) {
          failed += 1
          wallets.push({ name: meta.name || meta.id, published: false, missing: false, failed: true, error: err && err.message ? err.message : String(err) })
          console.log(`[wallet] admin handoff failed ${String(meta.name || meta.id)} ${err && err.message ? err.message : err}`)
        }
      }
      let ok = failed === 0
      try {
        await this.publishAdminProfile({ allowDuringHandoff: true })
      } catch (err) {
        ok = false
        console.log('[wallet] admin profile publish failed ' + (err && err.message ? err.message : err))
      }
      const pending = wallets.filter((w) => w.needsBackup).length
      return { ok: ok && pending === 0, published: wallets.filter((w) => w.published).length, missing: 0, pending, failed, wallets }
    })().finally(() => { this.adminHandoffRunning = null })
    return this.adminHandoffRunning
  }

  async closeWalletForRestore (meta) {
    const id = meta.id
    const key = meta.key
    while (this.opening.has(id)) {
      await this.opening.get(id).catch(() => {})
    }
    const wallet = this.opened.get(id)
    if (wallet) {
      try { await wallet.close() } catch {}
      this.opened.delete(id)
    }
    for (const map of [this.discoveries, this.syncVersions, this.inflightOps, this.stallSince, this.lastVersionAt, this.lastReconnectAt, this.autoJoinChecked]) {
      map.delete(id)
      map.delete(key)
    }
    for (const token of [id, key]) {
      const swarm = this.swarms.get(token)
      if (!swarm) continue
      try { await Promise.race([swarm.destroy(), new Promise((resolve) => setTimeout(resolve, 1500))]) } catch {}
      this.swarms.delete(token)
    }
    try { await this.closePublicWallet(key) } catch {}
  }

  async buildWalletSnapshot (meta) {
    const existing = meta && meta.snapshot ? normalizeWalletSnapshot(meta.snapshot) : null
    if (!meta || !meta.id) return existing
    try {
      const wallet = this.opened.get(meta.id) || await this.openMeta(meta)
      await Promise.race([
        wallet.update().catch(() => {}),
        new Promise((resolve) => setTimeout(resolve, 1500))
      ])
      const localHistory = await wallet.history(null)
      if ((!localHistory || !localHistory.length) && existing) return existing
      const balance = await wallet.balance(this.identity.floID)
      const supply = await wallet.supply().catch(() => '0')
      let members = []
      try { members = await wallet.members() } catch {}
      return normalizeWalletSnapshot({
        at: Date.now(),
        balance,
        supply,
        members,
        history: localHistory || []
      })
    } catch {
      return existing
    }
  }

  adminProfileFingerprint (wallets) {
    const normalized = wallets.map((w) => {
      if (!w || !w.snapshot) return w
      const snapshot = Object.assign({}, w.snapshot)
      delete snapshot.at
      return Object.assign({}, w, { snapshot })
    })
    return sha256Hex(b4a.from(JSON.stringify(normalized)))
  }

  async latestAdminProfileRecord () {
    const core = await this.initDirectory()
    this.refreshDirectoryDiscovery()
    await Promise.race([
      core.update().catch(() => {}),
      new Promise((resolve) => setTimeout(resolve, 900))
    ])
    for (let i = core.length - 1; i >= 0; i -= 1) {
      try {
        const block = await core.get(i)
        if (!block || !block.length) continue
        const head = b4a.toString(block.subarray(0, Math.min(block.length, 32)))
        if (!head.startsWith('{"t":"profile"')) continue
        const text = b4a.toString(block)
        const rec = JSON.parse(text)
        if (!rec || rec.t !== 'profile' || !rec.payload || !rec.sig) continue
        let plain = null
        try {
          plain = floCrypto.decryptData(rec.payload, this.identity.privKey)
          if (!floCrypto.verifySign(plain, rec.sig, this.identity.pubKey)) {
            console.log('[wallet] admin profile record rejected: bad signature')
            continue
          }
        } catch {
          continue
        }
        let profile = null
        try { profile = JSON.parse(plain) } catch { continue }
        if (!profile || profile.v !== 1 || profile.admin !== ADMIN_FLO_ID || !Array.isArray(profile.wallets)) continue
        return { rec, profile, fp: rec.fp || null }
      } catch {}
    }
    return null
  }

  async publishAdminProfile (options = {}) {
    if (!this.isAdmin || !this.metas.length) return null
    if (this.adminHandoffRunning && !options.allowDuringHandoff) return null
    const wallets = []
    for (const m of this.metas) {
      let snapshot = m.snapshot || null
      if (!m.needsBackup) {
        try {
          snapshot = await this.buildWalletSnapshot(m)
          if (snapshot) m.snapshot = snapshot
          const wallet = this.opened.get(m.id) || await this.openMeta(m)
          const viewVersion = Number(wallet.base && wallet.base.view && wallet.base.view.version) || 0
          if (viewVersion > (Number(m.ledgerVersion) || 0)) m.ledgerVersion = viewVersion
          const local = wallet.base && wallet.base.local
          const localKey = local && local.key ? local.key.toString('hex') : ''
          if (localKey && (!m.writerKey || localKey === m.writerKey)) {
            const writerLength = Number(local.length) || 0
            if (writerLength > (Number(m.writerLength) || 0)) m.writerLength = writerLength
          }
        } catch {}
      }
      wallets.push({
        id: m.id,
        dir: m.dir,
        name: m.name,
        assetId: m.assetId,
        cap: m.cap,
        decimals: Number.isInteger(m.decimals) ? m.decimals : 0,
        key: m.key,
        role: m.role,
        account: m.account,
        approved: !!m.approved,
        writerKey: m.writerKey || '',
        writerSecret: m.writerSecret || '',
        ledgerVersion: Number(m.ledgerVersion) || 0,
        writerLength: Number(m.writerLength) || 0,
        snapshot
      })
    }
    try { this.save() } catch {}
    const fp = this.adminProfileFingerprint(wallets)
    const latest = await this.latestAdminProfileRecord()
    if (latest && latest.fp === fp) return { published: false, current: true, fp }
    const plain = JSON.stringify({
      v: 1,
      at: Date.now(),
      admin: this.identity.floID,
      wallets
    })
    const payload = floCrypto.encryptData(plain, this.identity.pubKey)
    const sig = floCrypto.signData(plain, this.identity.privKey)
    const core = await this.initDirectory()
    if (!core.writable) throw new Error('directory core is not writable')
    const record = JSON.stringify({ t: 'profile', v: 2, at: Date.now(), fp, payload, sig })
    await core.append(record)
    console.log(`[wallet] admin profile published to directory wallets=${wallets.length} bytes=${record.length} fp=${fp.slice(0, 8)}`)
    return { published: true, fp }
  }

  async pullAdminProfile () {
    if (!this.isAdmin) return { fetched: false, changed: false }
    const latest = await this.latestAdminProfileRecord()
    if (!latest) return { fetched: false, changed: false }
    const profile = latest.profile
    let changed = false
    for (const raw of profile.wallets.slice(0, 2000)) {
      if (!raw || !/^[0-9a-f]{64}$/i.test(String(raw.key || ''))) continue
      const key = String(raw.key).toLowerCase()
      const id = String(raw.id || key)
      const existing = this.metas.find((m) => m.key === key || m.id === id)
      const clean = {
        id,
        dir: /^[A-Za-z0-9._-]+$/.test(String(raw.dir || '')) ? String(raw.dir) : 'k-' + key.slice(0, 16),
        name: String(raw.name || 'Wallet').slice(0, 80),
        assetId: String(raw.assetId || '').slice(0, 40),
        cap: String(raw.cap || '0'),
        decimals: (() => {
          const d = Number(raw.decimals)
          return Number.isInteger(d) && d >= 0 && d <= 18 ? d : 0
        })(),
        key,
        role: raw.role === 'issuer' ? 'issuer' : raw.role === 'allocator' ? 'allocator' : 'holder',
        account: raw.account ? String(raw.account) : undefined,
        approved: !!raw.approved,
        writerKey: String(raw.writerKey || ''),
        writerSecret: String(raw.writerSecret || ''),
        ledgerVersion: Number(raw.ledgerVersion) || 0,
        writerLength: Number(raw.writerLength) || 0,
        snapshot: normalizeWalletSnapshot(raw.snapshot)
      }
      if (!existing) {
        this.metas.push({ ...clean, imported: true, needsBackup: true })
        changed = true
      } else {
        if (!existing.writerSecret && clean.writerSecret) { existing.writerSecret = clean.writerSecret; changed = true }
        if (!existing.writerKey && clean.writerKey) { existing.writerKey = clean.writerKey; changed = true }
        if (clean.dir && !existing.dir) { existing.dir = clean.dir; changed = true }
        if (clean.ledgerVersion > (Number(existing.ledgerVersion) || 0)) {
          existing.ledgerVersion = clean.ledgerVersion
          changed = true
        }
        if (clean.writerLength > (Number(existing.writerLength) || 0)) {
          existing.writerLength = clean.writerLength
          changed = true
        }
        if (clean.snapshot && (!existing.snapshot || (clean.snapshot.at || 0) > (existing.snapshot.at || 0))) {
          existing.snapshot = clean.snapshot
          changed = true
        }
      }
    }
    if (changed) {
      this.save()
      this.rememberOwnDirectoryEntries()
      console.log(`[wallet] admin profile imported wallets=${profile.wallets.length} total=${this.metas.length}`)
    }
    return { fetched: true, changed }
  }

  async syncAdminProfile ({ force = false } = {}) {
    if (!this.isAdmin) return { changed: false, fetched: false }
    if (this.syncAdminProfileRunning) return this.syncAdminProfileRunning
    // Pause profile churn while a sign-out handoff is running.
    if (this.adminHandoffRunning || this._bgBackupRunning) return { changed: false, fetched: false, skipped: true }
    const now = Date.now()
    const needsRestore = this.metas.some((m) => m.needsBackup)
    const minInterval = (needsRestore || !this.metas.length) ? 8000 : 60000
    if (!force && now - this.lastAdminProfileSync < minInterval) return { changed: false, fetched: false, skipped: true }
    this.lastAdminProfileSync = now
    this.syncAdminProfileRunning = (async () => {
      let pulled = { changed: false, fetched: false }
      try { pulled = await this.pullAdminProfile() } catch (err) {
        console.log('[wallet] admin profile pull failed ' + (err && err.message ? err.message : err))
      }
      if (this.adminHandoffRunning) return pulled
      if (this.isAdmin) {
        const nowBackup = Date.now()
        if (force || this.metas.some((m) => m.needsBackup) || nowBackup - this.lastAdminBackupCheck >= 300000) {
          this.lastAdminBackupCheck = nowBackup
          try {
            const synced = await this.restoreAdminWalletsFromPeers()
            if (synced.restored) pulled.changed = true
          } catch (err) {
            console.log('[wallet] peer restore sync failed ' + (err && err.message ? err.message : err))
          }
        }
      }
      if (this.adminHandoffRunning) return pulled
      // Don't re-publish the profile while tokens are still restoring.
      const stillNeedsRestore = this.metas.some((m) => m.needsBackup)
      if (this.metas.length && !stillNeedsRestore) {
        try { await this.publishAdminProfile() } catch (err) {
          console.log('[wallet] admin profile publish failed ' + (err && err.message ? err.message : err))
        }
      }
      return pulled
    })().finally(() => { this.syncAdminProfileRunning = null })
    return this.syncAdminProfileRunning
  }

  async publicDebug (key) {
    try {
      const entries = await this.directoryEntries()
      const entry = key ? entries.find((e) => e.key === key) : entries[0]
      if (!entry) return { error: 'entry not found', entries: entries.map((e) => ({ name: e.name, key: e.key })) }
      const wallet = await this.openPublicWallet(entry)
      await Promise.race([
        wallet.update().catch(() => {}),
        new Promise((resolve) => setTimeout(resolve, 2500))
      ])
      return {
        entry: { name: entry.name, key: entry.key },
        balance: await wallet.balance(this.identity.floID),
        members: (await wallet.members()).length,
        swarmConnections: this.publicSwarms.get(entry.key) ? this.publicSwarms.get(entry.key).connections.size : null,
        localLength: wallet.base.local ? wallet.base.local.length : null,
        viewVersion: wallet.base.view ? wallet.base.view.version : null
      }
    } catch (err) {
      return { error: err.message }
    }
  }

  async searchAccount (account) {
    if (typeof account !== 'string' || !account.trim()) throw new Error('FLO ID is required')
    account = account.trim()
    const results = new Map()
    const addResult = (wallet) => {
      if (!wallet || !wallet.key) return
      const balance = wallet.balanceValue !== undefined ? wallet.balanceValue : wallet.balance
      if (balance === undefined || balance === null || BigInt(balance) <= 0n) {
        results.delete(wallet.key || wallet.id)
        return
      }
      results.set(wallet.key || wallet.id, wallet)
    }

    // The admin-published index is only a cache. Balances are authoritative from
    // each wallet's ledger, so use the index to fill gaps but always read the
    // directory wallets we can reach directly.
    try {
      const index = await this.latestBalanceIndex()
      for (const wallet of (index && index.wallets) || []) {
        const balance = wallet.balances && wallet.balances[account]
        if (!balance || BigInt(balance) <= 0n) continue
        results.set(wallet.key || wallet.id, {
          id: wallet.id,
          key: wallet.key,
          name: wallet.name || 'Wallet',
          assetId: wallet.assetId || '',
          decimals: Number.isInteger(wallet.decimals) ? wallet.decimals : 0,
          balance,
          supply: wallet.supply || '0'
        })
      }
    } catch {}

    const directory = await this.directoryEntries(false)
    const queue = directory.slice()
    const worker = async () => {
      while (queue.length) {
        const entry = queue.shift()
        if (!entry || !entry.key) continue
        try {
          const wallet = await this.resolveDirectoryEntry(entry)
          await Promise.race([
            wallet.update().catch(() => {}),
            new Promise((resolve) => setTimeout(resolve, 1500))
          ])
          const balance = await wallet.balance(account)
          const key = entry.key || (wallet.base && wallet.base.key ? wallet.base.key.toString('hex') : '')
          if (BigInt(balance) > 0n) {
            results.set(key, {
              id: entry.id || key,
              key,
              name: entry.name || 'Wallet',
              assetId: entry.assetId || '',
              decimals: Number.isInteger(entry.decimals) ? entry.decimals : await wallet.decimals().catch(() => 0),
              balance,
              supply: await wallet.supply().catch(() => '0')
            })
          } else {
            // Zero only counts if this copy has actually seen the account.
            const seen = await wallet.history(account).catch(() => [])
            if ((seen || []).some((tx) => tx.from === account)) results.delete(key)
          }
        } catch {}
      }
    }
    await Promise.all(Array.from({ length: Math.min(4, queue.length) }, () => worker()))

    return [...results.values()].sort((a, b) => String(a.name).localeCompare(String(b.name)))
  }

  async autoJoinRequests () {
    if (this.isAdmin) return { requests: [], changed: false }
    let changed = false
    const requests = []
    const pendingKeys = new Set((this.pending || []).map((p) => p.id))
    const metaKeys = new Set(this.metas.map((m) => m.key))
    const now = Date.now()

    for (const pending of this.pending || []) {
      if (!pending || !pending.auto || !pending.writerKey) continue
      if (this.ignored && this.ignored.has(pending.id)) continue
      const bindingSig = codec.signBinding(
        pending.id, this.identity.floID, this.identity.pubKey, pending.writerKey, this.identity.privKey
      )
      requests.push({
        walletKey: pending.id,
        targets: Array.isArray(pending.targets) && pending.targets.length ? pending.targets : [ADMIN_FLO_ID],
        request: encode(JOIN_PREFIX, {
          k: pending.id,
          w: pending.writerKey,
          a: this.identity.floID,
          p: this.identity.pubKey,
          s: bindingSig,
          n: pending.assetId || ''
        })
      })
    }

    const directory = await this.directoryEntries()
    const index = await this.latestBalanceIndex()
    const indexed = new Map(((index && index.wallets) || []).map((w) => [w.key, w]))
    for (const entry of directory) {
      if (!entry.key || metaKeys.has(entry.key) || pendingKeys.has(entry.key)) continue
      if (this.ignored && this.ignored.has(entry.key)) continue
      const last = this.autoJoinChecked.get(entry.key) || 0
      if (now - last < 20000) continue
      this.autoJoinChecked.set(entry.key, now)

      const indexEntry = indexed.get(entry.key)
      let balance = indexEntry && indexEntry.balances ? indexEntry.balances[this.identity.floID] : null
      let targets = indexEntry && Array.isArray(indexEntry.members) ? indexEntry.members.slice() : []
      if (!balance || BigInt(balance) <= 0n) {
        try {
          const wallet = await this.openPublicWallet(entry)
          await Promise.race([
            wallet.update().catch(() => {}),
            new Promise((resolve) => setTimeout(resolve, 1500))
          ])
          balance = await wallet.balance(this.identity.floID)
          try { targets = (await wallet.members()).map((m) => m.account) } catch {}
        } catch { continue }
      }
      if (!balance || BigInt(balance) <= 0n) continue
      targets = [...new Set(targets)].filter((account) => account && account !== this.identity.floID)
      if (!targets.length) targets = [ADMIN_FLO_ID]

      const keyPair = hcrypto.keyPair()
      const writerKey = Hypercore.key({
        version: 1,
        signers: [{ publicKey: keyPair.publicKey }]
      }).toString('hex')
      const writerSecret = b4a.toString(keyPair.secretKey, 'hex')
      const meta = {
        id: entry.id || entry.key,
        dir: 'k-' + entry.key.slice(0, 16) + '-' + writerKey.slice(0, 8),
        name: entry.name || 'Wallet',
        assetId: entry.assetId || '',
        cap: entry.cap || '0',
        decimals: Number.isInteger(entry.decimals) ? entry.decimals : 0,
        key: entry.key,
        role: 'holder',
        account: this.identity.floID,
        approved: false,
        auto: true,
        writerKey,
        writerSecret
      }
      this.metas.push(meta)
      metaKeys.add(entry.key)
      this.pending.push({
        id: entry.key,
        name: meta.name,
        assetId: meta.assetId,
        writerKey,
        writerSecret,
        account: this.identity.floID,
        auto: true,
        targets
      })
      pendingKeys.add(entry.key)
      changed = true
      const bindingSig = codec.signBinding(
        entry.key, this.identity.floID, this.identity.pubKey, writerKey, this.identity.privKey
      )
      requests.push({
        walletKey: entry.key,
        targets,
        request: encode(JOIN_PREFIX, {
          k: entry.key,
          w: writerKey,
          a: this.identity.floID,
          p: this.identity.pubKey,
          s: bindingSig,
          n: entry.assetId || ''
        })
      })
    }
    if (changed) {
      try { this.save() } catch {}
      try { this.savePending() } catch {}
    }
    return { requests, changed }
  }

  async prewarmAll () {
    for (const meta of this.metas) {
      try { await this.openMeta(meta) } catch {}
    }
  }

  async syncPending () {
    let changed = false
    for (const pending of [...(this.pending || [])]) {
      try {
        const st = await Promise.race([
          this.stateByKey(
            pending.id, pending.assetId, pending.name, pending.writerKey, pending.writerSecret
          ),
          new Promise((resolve) => setTimeout(() => resolve(null), 2500))
        ])
        if (st && (st.members || []).some((m) => m.account === this.identity.floID)) {
          this.pending = (this.pending || []).filter((p) => p.id !== pending.id)
          this.savePending()
          changed = true
        }
      } catch {}
    }
    return changed
  }

  async syncAll () {
    let changed = false
    const queue = this.metas.slice()
    const handleMeta = async (meta) => {
      try {
        const wallet = this.opened.get(meta.id) || await this.openMeta(meta)
        const before = wallet.base.view ? wallet.base.view.version : null
        await Promise.race([
          wallet.update().catch(() => {}),
          new Promise((resolve) => setTimeout(resolve, 1000))
        ])
        const after = wallet.base.view ? wallet.base.view.version : null
        const previous = this.syncVersions.get(meta.id)
        if (after !== null && this.syncVersions.has(meta.id) && previous !== after) {
          changed = true
        }
        this.syncVersions.set(meta.id, after)
        const now = Date.now()
        const advanced = after !== null && previous !== after
        if (advanced || !this.lastVersionAt.has(meta.id)) {
          this.lastVersionAt.set(meta.id, now)
          this.stallSince.delete(meta.id)
        }
        const swarm = this.swarms.get(meta.id)
        const discovery = this.discoveries.get(meta.id)
        const last = this.lastRefresh.get(meta.id) || 0
        if (discovery && swarm && swarm.connections.size === 0 && now - last > 10000) {
          this.lastRefresh.set(meta.id, now)
          discovery.refresh({ client: true, server: true })
            .then(() => {
              let nodes = null
              try { nodes = this.dht && this.dht.nodes ? this.dht.nodes.length : null } catch {}
              console.log(`[wallet] refresh-ok ${meta.id.slice(0, 8)} dhtOnline=${!!(this.dht && this.dht.online)} firewalled=${!!(this.dht && this.dht.firewalled)} nodes=${nodes}`)
            })
            .catch((err) => {
              console.log(`[wallet] refresh-failed ${meta.id.slice(0, 8)} ${err && err.message}`)
            })
        }
        const inflight = this.inflightOps.get(meta.id) || 0
        const waiting = inflight > 0 || (this.pending || []).some((p) => p.id === meta.id)
        if (waiting) {
          console.log(`[wallet] sync-wait ${meta.id.slice(0, 8)} version=${after} connections=${swarm ? swarm.connections.size : 0} inflight=${inflight}`)
        }
        if (swarm && swarm.connections.size > 0 && waiting) {
          if (!this.stallSince.has(meta.id)) this.stallSince.set(meta.id, now)
          const stalled = now - this.stallSince.get(meta.id)
          const sinceReconnect = now - (this.lastReconnectAt.get(meta.id) || 0)
          if (stalled >= 15000 && sinceReconnect >= 15000 && !this.reconnecting.has(meta.id)) {
            this.lastReconnectAt.set(meta.id, now)
            this.stallSince.delete(meta.id)
            this.reconnecting.add(meta.id)
            console.log(`[wallet] auto-reconnect stalled ${meta.name || meta.id} version=${after} connections=${swarm.connections.size} inflight=${inflight}`)
            this.reconnect(meta.id).catch(() => {}).finally(() => this.reconnecting.delete(meta.id))
          }
        } else if (!waiting) {
          this.stallSince.delete(meta.id)
        }
      } catch {}
    }
    const worker = async () => {
      while (queue.length) {
        const meta = queue.shift()
        await Promise.race([
          handleMeta(meta),
          new Promise((resolve) => setTimeout(resolve, 2500))
        ])
      }
    }
    await Promise.all(Array.from({ length: Math.min(4, queue.length) }, () => worker()))
    return changed
  }

  openOptions (extra) {
    return {
      ...extra,
      setup: ({ store, base }) => this.attachStore(store, base),
        onProgress: this.onProgress ? (step) => this.onProgress(step) : null
    }
  }

  _stuckWriterState (wallet) {
    const base = wallet && wallet.base
    const w = base && base.localWriter
    if (!base || !w || w.closed || w.opened === false || !w.core) return null
    if (base._draining || base._caughtup === false) return null
    if (base.linearizer && base.linearizer.updated) return null
    if (w.available !== w.length || w.core.length <= w.length) return null
    return { processed: w.length, core: w.core.length }
  }

  async _detachWalletTransport (meta, id = meta && meta.id, key = meta && meta.key) {
    for (const token of [id, key]) {
      if (!token) continue
      const swarm = this.swarms.get(token)
      if (swarm) {
        try {
          await Promise.race([
            swarm.destroy(),
            new Promise((resolve) => setTimeout(resolve, 2000))
          ])
        } catch {}
        this.swarms.delete(token)
      }
      this.discoveries.delete(token)
      for (const map of [this.syncVersions, this.inflightOps, this.stallSince, this.lastVersionAt, this.lastReconnectAt, this.autoJoinChecked]) {
        map.delete(token)
      }
    }
  }

  async _truncateLocalCoreOffline (dir, localKey, target) {
    const store = new Corestore(dir)
    await store.ready()
    try {
      const core = store.get({ key: localKey, exclusive: true })
      await core.ready()
      if (core.length <= target) return true
      if (!core.writable) throw new Error('local writer core is not writable')
      await core.truncate(target)
      await core.close().catch(() => {})
      return true
    } finally {
      try { await store.close() } catch {}
    }
  }

  async repairStuckWallet (meta, wallet) {
    // Trimming deletes blocks that may only be waiting for a peer. Never do it
    // automatically; the caller reports ELEDGERSTUCK and the data stays.
    if (!AUTO_TRIM_STUCK_WRITER) return null
    if (this.restoring.has(meta.id)) return null
    const stuck = this._stuckWriterState(wallet)
    if (!stuck || stuck.processed <= 0) return null
    const dir = wallet.dir
    const localKey = wallet.base && wallet.base.local ? wallet.base.local.key : null
    if (!dir || !localKey) return null
    const run = (async () => {
      console.log(`[wallet] stuck local writer ${localKey.toString('hex').slice(0, 8)} processed=${stuck.processed} core=${stuck.core}; trimming unreadable tail`)
      try { await wallet.close() } catch {}
      this.opened.delete(meta.id)
      await this._detachWalletTransport(meta)
      try {
        await this._truncateLocalCoreOffline(dir, localKey, stuck.processed)
        console.log(`[wallet] trimmed local writer tail to ${stuck.processed}`)
      } catch (err) {
        console.log('[wallet] trim local writer tail failed ' + (err && err.message ? err.message : err))
      }
      try {
        const reopened = await this.openMeta(meta, { allowDuringRestore: true })
        if (reopened) {
          meta.needsBackup = false
          try { this.save() } catch {}
          if (this.isAdmin) this.scheduleAdminBackup(meta.id, 1500)
        }
        return reopened
      } catch (err) {
        console.log('[wallet] reopen after tail trim failed ' + (err && err.message ? err.message : err))
        return null
      }
    })()
    this.restoring.set(meta.id, run)
    try {
      return await run
    } finally {
      this.restoring.delete(meta.id)
    }
  }

  async _withAppendRepair (meta, wallet, run) {
    try {
      return await run(wallet)
    } catch (err) {
      if (!err || err.code !== 'ELEDGERSTUCK') throw err
      const reopened = await this.repairStuckWallet(meta, wallet).catch(() => null)
      if (!reopened) throw err
      return run(reopened)
    }
  }

  async _presyncImportedWriter (meta, keyPair, timeoutMs = 12000) {
    const dir = path.join(this.root, meta.dir)
    fs.mkdirSync(dir, { recursive: true })
    const store = new Corestore(dir)
    let swarm = null
    try {
      const manifest = { version: store.manifestVersion, signers: [{ publicKey: keyPair.publicKey }] }
      const core = store.get({ keyPair, manifest, active: true, valueEncoding: 'binary' })
      await core.ready()
      const topic = hcrypto.discoveryKey(b4a.from(meta.key, 'hex'))
      swarm = new Hyperswarm()
      swarm.on('connection', (conn) => store.replicate(conn))
      const discovery = swarm.join(topic, { server: true, client: true })
      discovery.flushed().catch(() => {})
      const deadline = Date.now() + timeoutMs
      const expected = Number(meta.writerLength) || 0
      let downloaded = 0
      let quiet = 0
      while (Date.now() < deadline) {
        await Promise.race([
          core.update().catch(() => {}),
          new Promise((resolve) => setTimeout(resolve, 500))
        ])
        const target = Number(core.length) || 0
        if (target <= 0) {
          await new Promise((resolve) => setTimeout(resolve, 200))
          continue
        }
        if (target > downloaded) {
          const remaining = Math.max(1, deadline - Date.now())
          const ok = await Promise.race([
            core.download({ start: downloaded, end: target }).done().then(() => true).catch(() => false),
            new Promise((resolve) => setTimeout(() => resolve(false), remaining))
          ])
          if (!ok) break
          downloaded = target
          quiet = 0
          if (expected > 0 && downloaded >= expected) break
          continue
        }
        if (expected > 0 && downloaded < expected) {
          quiet = 0
          await new Promise((resolve) => setTimeout(resolve, 200))
          continue
        }
        quiet += 1
        if (quiet >= 2) break
        await new Promise((resolve) => setTimeout(resolve, 150))
      }
      await core.close().catch(() => {})
      if (downloaded > 0) {
        console.log(`[wallet] imported writer presynced ${String(meta.name || meta.id).slice(0, 24)} blocks=${downloaded}${expected ? ' expected=' + expected : ''}`)
      }
      return expected > 0 ? downloaded >= expected : downloaded > 0
    } finally {
      try { if (swarm) await swarm.destroy() } catch {}
      try { await store.close() } catch {}
    }
  }

  async openMeta (meta, options = {}) {
    if (!meta) throw new Error('wallet not found')
    this.onProgress?.('openMeta:start')
    while (!options.allowDuringRestore && this.restoring.has(meta.id)) {
      await this.restoring.get(meta.id).catch(() => {})
    }
    if (this.opened.has(meta.id)) return this.opened.get(meta.id)
    if (this.opening.has(meta.id)) return this.opening.get(meta.id)
    const opening = (async () => {
      // Use the stored writer keypair whenever we have it, so reopening a
      // holder (or admin) wallet keeps its registered writer instead of
      // letting Autobase create a fresh local writer that is not in the ledger.
      const storedKeyPair = meta.writerKey && meta.writerSecret
        ? (() => {
            const secretKey = b4a.from(meta.writerSecret, 'hex')
            const publicKey = secretKey.length === 64
              ? secretKey.subarray(32, 64)
              : b4a.from(meta.writerKey, 'hex')
            return { publicKey, secretKey }
          })()
        : null
      // Imported admin profiles need their writer blocks from peers before the
      // local writer can be opened against the imported keypair.
      if (meta.imported && storedKeyPair) {
        const ready = await this._presyncImportedWriter(meta, storedKeyPair).catch(() => false)
        if (!ready) throw new Error('wallet data is not available from peers yet')
      }
      const wallet = await Wallet.open({
        dir: path.join(this.root, meta.dir),
        key: b4a.from(meta.key, 'hex'),
        identity: this.identity,
        name: meta.name,
        keyPair: storedKeyPair,
        setup: ({ store, base }) => this.attachStore(store, base),
        onProgress: this.onProgress ? (step) => this.onProgress(step) : null
      })
      if (meta.writerKey) {
        const localKey = wallet.base.local ? wallet.base.local.key.toString('hex') : null
        if (localKey && localKey !== meta.writerKey) {
          console.log('[wallet] writer key mismatch ' + meta.id.slice(0, 8) +
            ' meta=' + meta.writerKey.slice(0, 8) + ' local=' + localKey.slice(0, 8))
        }
      }
      this.opened.set(meta.id, wallet)
      await this.attachReplication(wallet)
      await this.maybeRepairView(wallet)
      return wallet
    })()
    this.opening.set(meta.id, opening)
    try {
      return await opening
    } finally {
      this.opening.delete(meta.id)
    }
  }

  async createWallet ({ name, assetId, cap, decimals }) {
    if (!this.isAdmin) throw new Error('only the admin issuer can create wallets')
    name = String(name || '').trim() || 'Wallet'
    assetId = String(assetId || '').trim().toUpperCase()
    if (!/^[A-Z0-9._-]{2,32}$/.test(assetId)) throw new Error('asset id must be 2-32 letters/digits')
    if (!/^[1-9][0-9]*$/.test(String(cap))) throw new Error('cap must be a positive integer')
    const dec = decimals === undefined ? 4 : Number(decimals)
    if (!Number.isInteger(dec) || dec < 0 || dec > 18) throw new Error('decimals must be an integer between 0 and 18')

    const dir = 'w-' + b4a.toString(crypto.randomBytes(6), 'hex')
    const wallet = await Wallet.create({
      dir: path.join(this.root, dir),
      identity: this.identity,
      name,
      assetId,
      cap: String(cap),
      decimals: dec
    })

    const local = wallet.base && wallet.base.local ? wallet.base.local : null
    const localKeyPair = local && local.keyPair ? local.keyPair : null
    const meta = {
      id: wallet.key.toString('hex'),
      dir,
      name,
      assetId,
      cap: String(cap),
      decimals: dec,
      key: wallet.key.toString('hex'),
      role: 'issuer',
      writerKey: local && local.key ? local.key.toString('hex') : '',
      writerSecret: localKeyPair && localKeyPair.secretKey
        ? b4a.toString(localKeyPair.secretKey, 'hex')
        : ''
    }
    this.metas.push(meta)
    this.opened.set(meta.id, wallet)
    this.save()
    await this.attachReplication(wallet)
    if (this.isAdmin) {
      this.publishDirectory().catch(() => {})
      this.publishBalanceIndex().catch(() => {})
      this.publishAdminProfile().catch(() => {})
    }
    return meta
  }

  list () {
    const metas = this.isAdmin
      ? this.metas
      : this.metas.filter((m) => !m.account || m.account === this.identity.floID)
    return metas.map((meta) => ({
      ...meta,
      decimals: Number.isInteger(meta.decimals) ? meta.decimals : 0
    }))
  }

  getMeta (id) {
    const meta = id ? this.metas.find((m) => m.id === id) : this.metas[0]
    if (!meta) throw new Error('wallet not found')
    return meta
  }

  async writerCoreKey (publicKey) {
    if (!/^[0-9a-f]{64}$/i.test(publicKey)) throw new Error('invalid writer public key')
    if (!this.writerKeyStore) {
      this.writerKeyStore = new Corestore(path.join(this.root, 'writer-keys'))
    }
    const store = this.writerKeyStore
    const core = store.get({
      manifest: {
        version: store.manifestVersion,
        signers: [{ publicKey: b4a.from(publicKey, 'hex') }]
      }
    })
    await core.ready()
    const key = core.key.toString('hex')
    await core.close()
    return key
  }

  async joinForWallet (key, asset) {
    if (!/^[0-9a-f]{64}$/i.test(key)) throw new Error('invalid wallet key')
    this.onProgress?.('join:start')
    const dir = 'k-' + key.slice(0, 16)
    let wallet = this.opened.get(key)
    if (!wallet) {
      wallet = await Wallet.open({
        dir: path.join(this.root, dir),
        key: b4a.from(key, 'hex'),
        identity: this.identity,
        name: 'Wallet',
        setup: ({ store, base }) => this.attachStore(store, base),
        onProgress: this.onProgress ? (step) => this.onProgress(step) : null
      })
      this.opened.set(key, wallet)
      await this.attachReplication(wallet)
    }
    const writerKey = wallet.base.local.key.toString('hex')
    const account = this.identity.floID
    const pubKey = this.identity.pubKey
    const bindingSig = codec.signBinding(key, account, pubKey, writerKey, this.identity.privKey)
    return {
      requestCode: encode(JOIN_PREFIX, { k: key, w: writerKey, a: account, p: pubKey, s: bindingSig }),
      writerKey
    }
  }

  async stateByKey (key, asset, name, writerKey, writerSecret) {
    if (!/^[0-9a-f]{64}$/i.test(key)) throw new Error('invalid wallet key')
    this.onProgress?.('state:start')
    let meta = this.metas.find((m) => m.key === key)
    // An existing meta is authoritative. A late public/auto-join call must not
    // replace its directory or registered writer with a new random writer.
    const dir = meta && meta.dir
      ? meta.dir
      : (writerKey
          ? 'k-' + key.slice(0, 16) + '-' + writerKey.slice(0, 8)
          : 'k-' + key.slice(0, 16))
    const openWriterKey = meta ? (meta.writerKey || '') : writerKey
    const openWriterSecret = meta ? (meta.writerSecret || '') : writerSecret
    let wallet = (meta && this.opened.get(meta.id)) || this.opened.get(key)
    if (!wallet) {
      if (meta) {
        wallet = await this.openMeta(meta)
      } else {
        wallet = await Wallet.open({
          dir: path.join(this.root, dir),
          key: b4a.from(key, 'hex'),
          identity: this.identity,
          name: name || 'Wallet',
          setup: ({ store, base }) => this.attachStore(store, base),
          onProgress: this.onProgress ? (step) => this.onProgress(step) : null,
          keyPair: openWriterKey && openWriterSecret ? (() => {
            const secretKey = b4a.from(openWriterSecret, 'hex')
            const publicKey = secretKey.length === 64
              ? secretKey.subarray(32, 64)
              : b4a.from(openWriterKey, 'hex')
            return { publicKey, secretKey }
          })() : null
        })
        this.opened.set(key, wallet)
        await this.attachReplication(wallet)
      }
    }
    this.onProgress?.('state:update')
    await Promise.race([
      wallet.update().catch(() => {}),
      new Promise((resolve) => setTimeout(resolve, 2000))
    ])
    this.onProgress?.('state:updated')
    try {
      this.syncVersions.set(key, wallet.base.view ? wallet.base.view.version : null)
    } catch {}
    let members = []
    try { members = await wallet.members() } catch {}
    this.onProgress?.('state:members')
    const localDecimals = await wallet.decimals().catch(() => 0)
    const storedDecimals = meta && Number.isInteger(meta.decimals) ? meta.decimals : 0
    const decimals = localDecimals > 0 ? localDecimals : storedDecimals
    if (!meta) {
      meta = {
        id: key,
        dir,
        name: name || 'Wallet',
        assetId: asset || '',
        cap: '0',
        decimals,
        key,
        role: 'holder',
        account: this.identity.floID,
        approved: false,
        writerKey: writerKey || (wallet.base.local ? wallet.base.local.key.toString('hex') : ''),
        writerSecret: writerSecret || (wallet.base.local && wallet.base.local.keyPair && wallet.base.local.keyPair.secretKey
          ? b4a.toString(wallet.base.local.keyPair.secretKey, 'hex')
          : '')
      }
      this.metas.push(meta)
    } else {
      if (asset && !meta.assetId) meta.assetId = asset
      if (name) meta.name = name
      if (meta.decimals !== decimals) meta.decimals = decimals
      // Keep the directory and writer identity that the holder originally
      // registered. Fill them only if they were never persisted.
      if (!meta.dir) meta.dir = dir
      if (!meta.writerKey) {
        const local = wallet.base.local
        if (local && local.key) meta.writerKey = local.key.toString('hex')
      }
      if (!meta.writerSecret) {
        const local = wallet.base.local
        if (local && local.keyPair && local.keyPair.secretKey) {
          meta.writerSecret = b4a.toString(local.keyPair.secretKey, 'hex')
        }
      }
    }
    if (members.some((m) => m.account === this.identity.floID)) {
      meta.approved = true
      this.closePublicWallet(key).catch(() => {})
      if (!wallet.base.isIndexer) this.forceActivateIndexer(key).catch(() => {})
    }
    const myMember = members.find((m) => m.account === this.identity.floID)
    if (myMember && myMember.role && meta.role !== myMember.role) {
      meta.role = myMember.role
      try { this.save() } catch {}
    }
    try { this.save() } catch {}
    this.onProgress?.('state:balance')
    const localBalance = await wallet.balance(this.identity.floID)
    this.onProgress?.('state:supply')
    const localSupply = await wallet.supply()
    this.onProgress?.('state:history')
    const localHistory = await wallet.history(this.identity.floID)
    const snapshot = meta.snapshot && Array.isArray(meta.snapshot.history) && meta.snapshot.history.length
      ? normalizeWalletSnapshot(meta.snapshot)
      : null
    const useSnapshot = !!snapshot && (meta.needsBackup === true || !localHistory.length)
    if (this.isAdmin && useSnapshot && meta.needsBackup !== true) { meta.needsBackup = true; try { this.save() } catch {} }
    const balance = useSnapshot && snapshot.balance !== undefined ? snapshot.balance : localBalance
    const supply = useSnapshot && snapshot.supply !== undefined ? snapshot.supply : localSupply
    const history = useSnapshot ? snapshot.history : localHistory
    const visibleMembers = useSnapshot && snapshot.members.length ? snapshot.members : members
    this.onProgress?.('state:history-done')
    this.onProgress?.('state:returning')
    return {
      id: key,
      name: meta.name || 'Wallet',
      assetId: meta.assetId || asset || '',
      decimals,
      role: (myMember && myMember.role) || meta.role || (this.isAdmin ? 'issuer' : 'holder'),
      account: this.identity.floID,
      balance,
      supply,
      history,
      members: visibleMembers,
      snapshotOnly: useSnapshot,
      snapshotAt: useSnapshot ? snapshot.at : null,
      writable: !useSnapshot && !meta.needsBackup && !!wallet.base.writable,
      canWrite: !useSnapshot && !meta.needsBackup && (this.isAdmin || meta.approved === true || members.some((m) => m.account === this.identity.floID)),
      localKey: wallet.base.local.key.toString('hex'),
      metaWriterKey: meta.writerKey || ''
    }
  }

  async members (id) {
    const meta = this.getMeta(id)
    const wallet = await this.openMeta(meta)
    await Promise.race([
      wallet.update().catch(() => {}),
      new Promise((resolve) => setTimeout(resolve, 300))
    ])
    return wallet.members()
  }

  async state (id) {
    const meta = this.getMeta(id)
    const wallet = await this.openMeta(meta)
    await Promise.race([
      wallet.update().catch(() => {}),
      new Promise((resolve) => setTimeout(resolve, 2000))
    ])
    try {
      this.syncVersions.set(meta.id, wallet.base.view ? wallet.base.view.version : null)
    } catch {}
    let members = []
    try { members = await wallet.members() } catch {}
    const localDecimals = await wallet.decimals().catch(() => 0)
    const storedDecimals = Number.isInteger(meta.decimals) ? meta.decimals : 0
    const decimals = localDecimals > 0 ? localDecimals : storedDecimals
    if (meta.decimals !== decimals) {
      meta.decimals = decimals
      try { this.save() } catch {}
    }
    if (!this.isAdmin && meta.approved !== true) {
      const mine = members.find((m) => m.account === this.identity.floID)
      if (mine) {
        meta.approved = true
        if (mine.role && meta.role !== mine.role) meta.role = mine.role
        this.save()
      }
    } else {
      const mine = members.find((m) => m.account === this.identity.floID)
      if (mine && mine.role && meta.role !== mine.role) {
        meta.role = mine.role
        try { this.save() } catch {}
      }
    }
    const localHistory = await wallet.history(this.isAdmin ? null : this.identity.floID)
    const snapshot = meta.snapshot && Array.isArray(meta.snapshot.history) && meta.snapshot.history.length
      ? normalizeWalletSnapshot(meta.snapshot)
      : null
    const useSnapshot = !!snapshot && (meta.needsBackup === true || !localHistory.length)
    if (this.isAdmin && useSnapshot && meta.needsBackup !== true) { meta.needsBackup = true; try { this.save() } catch {} }
    const visibleMembers = useSnapshot && snapshot.members.length ? snapshot.members : members
    return {
      ...meta,
      decimals,
      role: (members.find((m) => m.account === this.identity.floID) || {}).role || meta.role || (this.isAdmin ? 'issuer' : 'holder'),
      account: this.identity.floID,
      balance: useSnapshot && snapshot.balance !== undefined ? snapshot.balance : await wallet.balance(this.identity.floID),
      supply: useSnapshot && snapshot.supply !== undefined ? snapshot.supply : await wallet.supply(),
      cap: ((await wallet.base.view.get('meta/cap')) || {}).value || meta.cap,
      history: useSnapshot ? snapshot.history : localHistory,
      members: visibleMembers,
      snapshotOnly: useSnapshot,
      snapshotAt: useSnapshot ? snapshot.at : null,
      writable: !useSnapshot && !meta.needsBackup && !!wallet.base.writable,
      canWrite: !useSnapshot && !meta.needsBackup && (this.isAdmin || meta.approved === true || members.some((m) => m.account === this.identity.floID))
    }
  }

  async issue (id, amount) {
    if (!/^[1-9][0-9]*$/.test(String(amount))) throw new Error('amount must be a positive integer')
    const meta = this.getMeta(id)
    const wallet = await this.openMeta(meta)
    const selfEntry = wallet.base.view ? await wallet.base.view.get('accounts/' + this.identity.floID) : null
    const selfRole = selfEntry && selfEntry.value ? selfEntry.value.role : null
    if (selfRole !== 'issuer' && selfRole !== 'allocator') {
      throw new Error('only the issuer or an allocator can create credits')
    }
    const supply = BigInt(await wallet.supply() || '0')
    const capEntry = await wallet.base.view.get('meta/cap')
    const cap = capEntry ? capEntry.value : null
    if (cap && supply + BigInt(amount) > BigInt(cap)) {
      throw new Error('Supply cap reached (' + cap + ')')
    }
    const txId = 'w-' + Date.now() + '-' + b4a.toString(crypto.randomBytes(3), 'hex')
    await this._withAppendRepair(meta, wallet, (w) => w.issue({ to: this.identity.floID, amount: String(amount), txId }))
    this.publishBalanceIndex().catch(() => {})
    this.scheduleAdminBackup(id)
    return { id, pendingState: true }
  }

  async send (id, to, amount) {
    if (!/^[1-9][0-9]*$/.test(String(amount))) throw new Error('amount must be a positive integer')
    if (typeof to !== 'string' || !to) throw new Error('recipient is required')
    const meta = this.getMeta(id)
    const wallet = await this.openMeta(meta)
    const txId = 's-' + Date.now() + '-' + b4a.toString(crypto.randomBytes(3), 'hex')
    console.log(`[wallet] send-begin ${id.slice(0, 8)} amount=${amount} to=${String(to).slice(0, 8)}`)
    this.onProgress?.('send:transfer')
    this.inflightOps.set(id, (this.inflightOps.get(id) || 0) + 1)
    try {
      await this._withAppendRepair(meta, wallet, (w) => w.transfer({
        to,
        amount: String(amount),
        txId,
        onProgress: this.onProgress ? (step) => this.onProgress(step) : null
      }))
    } catch (err) {
      console.log(`[wallet] send-fail ${id.slice(0, 8)} ${err && err.message ? err.message : err}`)
      throw err
    } finally {
      const n = (this.inflightOps.get(id) || 0) - 1
      if (n > 0) this.inflightOps.set(id, n)
      else this.inflightOps.delete(id)
      console.log(`[wallet] send-end ${id.slice(0, 8)}`)
    }
    this.onProgress?.('send:done')
    if (this.isAdmin) {
      this.publishBalanceIndex().catch(() => {})
      this.scheduleAdminBackup(id)
    }
    return { id, pendingState: true }
  }

  invite (id) {
    if (!this.isAdmin) throw new Error('only the admin issuer can invite')
    const meta = this.getMeta(id)
    const expiresAt = Date.now() + 10 * 60 * 1000
    const signed = codec.signOperation({
      v: 1,
      type: 'WALLET_INVITE',
      k: meta.key,
      n: meta.name,
      a: meta.assetId,
      c: String(meta.cap),
      exp: expiresAt,
      admin: this.identity.floID,
      pubKey: this.identity.pubKey,
      signer: this.identity.floID
    }, this.identity.privKey)
    return { code: encode(INVITE_PREFIX, signed), expiresAt }
  }

  async join (code) {
    this.joinStep = 'start'
    if (this.isAdmin) throw new Error('the admin cannot join its own wallet invite')
    if (typeof code === 'string' && /^https?:\/\//i.test(code)) {
      const match = code.match(/[?&]invite=([^&]+)/)
      if (match) code = decodeURIComponent(match[1])
    }

    if (typeof code === 'string' && code.startsWith(INVITE_V2)) {
      this.joinStep = 'decode-v2'
      const short = decodeV2(code)
      if (short.exp < Math.floor(Date.now() / 1000)) {
        throw new Error('this invite has expired — ask the admin for a new link')
      }
      if (!/^[0-9a-f]{64}$/i.test(short.k)) throw new Error('invalid wallet key')
      return this.joinShort(short)
    }

    const invite = decode(INVITE_PREFIX, code)
    if (typeof invite.exp !== 'number' || invite.exp < Date.now()) {
      throw new Error('this invite has expired — ask the admin for a new link')
    }
    if (!codec.verifyOperation(invite, invite.pubKey)) {
      throw new Error('this invite has an invalid signature')
    }
    if (invite.admin !== ADMIN_FLO_ID || codec.floIDFor(invite.pubKey) !== invite.admin) {
      throw new Error('this invite was not issued by the RanchiMall admin')
    }
    if (!/^[0-9a-f]{64}$/i.test(invite.k)) throw new Error('invalid wallet key')
    this.unignore(invite.k)

    const existing = this.metas.find((m) => m.key === invite.k)
    if (existing) {
      return { wallet: await this.state(existing.id), requestCode: await this.joinRequest(existing) }
    }

    const dir = 'w-' + b4a.toString(crypto.randomBytes(6), 'hex')
    const wallet = await Wallet.open({
      dir: path.join(this.root, dir),
      key: b4a.from(invite.k, 'hex'),
      identity: this.identity,
      name: invite.n
    })

    const local = wallet.base.local
    const meta = {
      id: invite.k,
      dir,
      name: invite.n,
      assetId: invite.a,
      cap: String(invite.c),
      key: invite.k,
      role: 'holder',
      account: this.identity.floID,
      writerKey: local && local.key ? local.key.toString('hex') : '',
      writerSecret: local && local.keyPair && local.keyPair.secretKey
        ? b4a.toString(local.keyPair.secretKey, 'hex')
        : ''
    }
    this.metas.push(meta)
    this.opened.set(meta.id, wallet)
    this.save()
    await this.attachReplication(wallet)
    return { wallet: this.metaState(meta), requestCode: await this.joinRequest(meta) }
  }

  metaState (meta) {
    return {
      ...meta,
      role: meta.role || 'holder',
      account: this.identity.floID,
      balance: '0',
      supply: '0',
      history: [],
      members: [],
      writable: false
    }
  }

  async registerHolder ({ key, asset, writerKey, writerSecret }) {
    if (this.isAdmin) throw new Error('admin does not register as holder')
    if (!/^[0-9a-f]{64}$/i.test(key)) throw new Error('invalid wallet key')
    if (this.metas.find((m) => m.key === key)) return { ok: true }
    const dir = 'w-' + b4a.toString(crypto.randomBytes(6), 'hex')
    this.metas.push({
      id: key,
      dir,
      name: 'Wallet',
      assetId: String(asset || ''),
      cap: '0',
      key,
      role: 'holder',
      account: this.identity.floID,
      approved: false,
      writerKey: String(writerKey || ''),
      writerSecret: String(writerSecret || '')
    })
    this.save()
    return { ok: true }
  }

  async joinShort (invite) {
    this.joinStep = 'existing'
    this.unignore(invite.k)
    const existing = this.metas.find((m) => m.key === invite.k && m.writerKey)
    if (existing) {
      return { wallet: this.metaState(existing), requestCode: await this.joinRequest(existing) }
    }

    this.metas = this.metas.filter((m) => m.key !== invite.k)
    this.joinStep = 'keypair'
    const dir = 'w-' + b4a.toString(crypto.randomBytes(6), 'hex')
    const keyPair = hcrypto.keyPair()
    const writerKey = b4a.toString(keyPair.publicKey, 'hex')
    const writerSecret = b4a.toString(keyPair.secretKey, 'hex')
    const meta = {
      id: invite.k,
      dir,
      name: 'Wallet',
      assetId: invite.a,
      cap: '0',
      key: invite.k,
      role: 'holder',
      account: this.identity.floID,
      approved: false,
      writerKey,
      writerSecret
    }
    this.metas.push(meta)
    this.joinStep = 'save'
    this.save()
    this.joinStep = 'request'
    return { wallet: this.metaState(meta), requestCode: this.joinRequestFrom(meta, writerKey) }
  }

  joinRequestFrom (meta, writerKey) {
    const account = this.identity.floID
    const pubKey = this.identity.pubKey
    const bindingSig = codec.signBinding(meta.key, account, pubKey, writerKey, this.identity.privKey)
    return encode(JOIN_PREFIX, { k: meta.key, w: writerKey, a: account, p: pubKey, s: bindingSig })
  }

  async joinRequest (meta) {
    if (meta.writerKey) return this.joinRequestFrom(meta, meta.writerKey)
    const wallet = await this.openMeta(meta)
    return this.joinRequestFrom(meta, wallet.base.local.key.toString('hex'))
  }

  async approve (code, options = {}) {
    const join = decode(JOIN_PREFIX, code)
    if (!codec.verifyBinding(join.k, join.a, join.p, join.w, join.s)) {
      throw new Error('invalid join request signature')
    }
    const meta = this.metas.find((m) => m.key === join.k)
    if (!meta) throw new Error('this join request is for a different wallet')
    const wallet = await this.openMeta(meta)
    const requestedRole = options && options.role === 'allocator' ? 'allocator' : 'holder'
    const txId = 'j-' + codec.sha256(b4a.from(join.a + ':' + join.w))
    return await this._withAppendRepair(meta, wallet, async (w) => {
      const issuerEntry = await w.base.view.get('meta/issuerAccount')
      const issuerId = issuerEntry && issuerEntry.value
      if (requestedRole === 'allocator' && issuerId !== this.identity.floID) {
        throw new Error('only the issuer can add an allocator')
      }
      const existingAccount = await w.base.view.get('accounts/' + join.a)
      const existingWriter = await w.base.view.get('writers/' + join.w)
      const existingRole = existingAccount && existingAccount.value ? existingAccount.value.role : null
      if (existingWriter) {
        if (requestedRole === 'allocator' && existingRole !== 'allocator' && existingRole !== 'issuer') {
          await w.setRole({ account: join.a, role: 'allocator', txId: 'r-' + txId })
        }
        this.approveStep = 'done'
        return { ...meta, role: existingRole || 'holder', account: join.a }
      }
      if (existingAccount) {
        this.approveStep = 'add-writer'
        await w.addWriter({
          account: join.a,
          pubKey: join.p,
          writerKey: join.w,
          bindingSig: join.s,
          txId
        })
        if (requestedRole === 'allocator' && existingRole !== 'allocator' && existingRole !== 'issuer') {
          await w.setRole({ account: join.a, role: 'allocator', txId: 'r-' + txId })
        }
        this.approveStep = 'done'
        if (this.isAdmin) this.scheduleAdminBackup(meta.id)
        return { ...meta, role: requestedRole, account: join.a }
      }
      this.approveStep = 'add-member'
      await w.addMemberWithBinding({
        account: join.a,
        pubKey: join.p,
        writerKey: join.w,
        bindingSig: join.s,
        txId,
        role: requestedRole
      })
      this.approveStep = 'done'
      if (this.isAdmin) this.scheduleAdminBackup(meta.id)
      return { ...meta, role: 'issuer', account: this.identity.floID }
    })
  }

  async setRole (id, account, role) {
    if (role !== 'holder' && role !== 'allocator') throw new Error('invalid member role')
    if (typeof account !== 'string' || !account) throw new Error('member account required')
    const meta = this.getMeta(id)
    const wallet = await this.openMeta(meta)
    const issuerEntry = await wallet.base.view.get('meta/issuerAccount')
    if (!issuerEntry || issuerEntry.value !== this.identity.floID) {
      throw new Error('only the issuer can change member roles')
    }
    const target = await wallet.base.view.get('accounts/' + account)
    if (!target || !target.value) throw new Error('member not found')
    if (target.value.role === 'issuer') throw new Error('the issuer role cannot be changed')
    if (!target.value.active) throw new Error('member is not active')
    if (target.value.role === role) return { id, account, role, unchanged: true }
    const txId = 'r-' + Date.now() + '-' + b4a.toString(crypto.randomBytes(3), 'hex')
    await this._withAppendRepair(meta, wallet, (w) => w.setRole({ account, role, txId }))
    if (this.isAdmin) this.scheduleAdminBackup(id)
    return { id, account, role }
  }

  async getDht () {
    if (!this.dht || this.dht.destroyed) {
      this.dht = new DHT()
      this._ownsDht = true
      await this.dht.ready()
    }
    return this.dht
  }

  codeKeyPair (code) {
    const seed = hcrypto.hash(b4a.from('ranchimall-join-code-v1:' + String(code)))
    return hcrypto.keyPair(seed)
  }

  inviteCodeKeyPair (code) {
    const seed = hcrypto.hash(b4a.from('ranchimall-invite-code-v1:' + String(code)))
    return hcrypto.keyPair(seed)
  }

  async publishInviteCode (code, invite) {
    if (!/^[0-9]{6}$/.test(String(code))) throw new Error('code must be 6 digits')
    if (!this.isAdmin) throw new Error('only the admin can create an invite code')
    const expiresAt = Date.now() + 30 * 60 * 1000
    const dht = await this.getDht()
    const kp = this.inviteCodeKeyPair(code)
    await dht.mutablePut(kp, b4a.from(JSON.stringify({
      v: 1, exp: expiresAt, k: invite.k, a: invite.a
    })))
    return { expiresAt }
  }

  async fetchInviteCode (code) {
    if (!/^[0-9]{6}$/.test(String(code))) throw new Error('code must be 6 digits')
    const dht = await this.getDht()
    const kp = this.inviteCodeKeyPair(code)
    const record = await dht.mutableGet(kp.publicKey)
    if (!record || !record.value) throw new Error('no wallet found for that code')
    const payload = JSON.parse(b4a.toString(record.value))
    if (!payload.exp || payload.exp < Date.now()) throw new Error('that invite code has expired')
    return { k: payload.k, a: payload.a, exp: payload.exp }
  }

  async publishJoinCode (code, request) {
    if (!/^[0-9]{6}$/.test(String(code))) throw new Error('code must be 6 digits')
    const expiresAt = Date.now() + 10 * 60 * 1000
    const dht = await this.getDht()
    const kp = this.codeKeyPair(code)
    await dht.mutablePut(kp, b4a.from(JSON.stringify({ v: 1, exp: expiresAt, request })))
    return { expiresAt }
  }

  async fetchJoinCode (code) {
    if (!/^[0-9]{6}$/.test(String(code))) throw new Error('code must be 6 digits')
    const dht = await this.getDht()
    const kp = this.codeKeyPair(code)
    const record = await dht.mutableGet(kp.publicKey)
    if (!record || !record.value) throw new Error('no join request found for that code')
    const payload = JSON.parse(b4a.toString(record.value))
    if (!payload.exp || payload.exp < Date.now()) throw new Error('that join code has expired')
    return payload.request
  }

  async addWriterToBase (id, writerKey, account, pubKey) {
    if (!this.isAdmin) throw new Error('only the admin can add a writer')
    if (!/^[0-9a-f]{64}$/i.test(writerKey)) throw new Error('invalid writer key')
    const meta = this.getMeta(id)
    const wallet = await this.openMeta(meta)
    const writer = await wallet.base.view.get('writers/' + writerKey)
    const binding = await wallet.base.view.get('bindings/' + writerKey)
    const acct = writer && writer.value ? writer.value.account : account
    const key = binding && binding.value ? binding.value.pubKey : pubKey
    const bindingSig = binding && binding.value ? binding.value.bindingSig : ''
    if (!acct || !key) throw new Error('account and pubkey are required for a new writer')
    if (!bindingSig) throw new Error('binding signature is not stored for this writer')
    const txId = 'wr-' + Date.now().toString(36) + '-' + writerKey.slice(0, 8)
    await wallet.addWriter({ account: acct, pubKey: key, writerKey, bindingSig, txId })
    return { ok: true }
  }

  async forceActivateIndexer (id) {
    const meta = this.getMeta(id)
    const wallet = await this.openMeta(meta)
    await Promise.race([wallet.update().catch(() => {}), new Promise((resolve) => setTimeout(resolve, 1500))])
    const base = wallet.base
    const local = base.local
    const localKey = local ? local.key.toString('hex') : null
    const listed = (base.system && base.system.indexers ? base.system.indexers : []).some((i) => i.key && i.key.toString('hex') === localKey)
    if (!base.localWriter || !listed) return { changed: false, listed: !!listed, localWriter: !!base.localWriter }
    base.localWriter.isActiveIndexer = true
    base.isIndexer = true
    return { changed: true, isIndexer: !!base.isIndexer, active: !!base.localWriter.isActiveIndexer }
  }

  _localWriterIdle (wallet) {
    const w = wallet && wallet.base && wallet.base.localWriter
    return !!(w && !w.closed && w.opened !== false && w.idle())
  }

  async _writerCoreHas (wallet, writerKey, length) {
    try {
      const core = wallet.store.get({ key: b4a.from(writerKey, 'hex'), valueEncoding: 'binary' })
      try {
        await core.ready()
        return Number(core.length) >= Number(length || 0)
      } finally {
        await core.close().catch(() => {})
      }
    } catch {
      return false
    }
  }

  async promoteIndexers () {
    if (this.promotingIndexers) return false
    this.promotingIndexers = true
    let changed = false
    try {
      for (const meta of this.metas) {
        try {
          let wallet = this.opened.get(meta.id) || await this.openMeta(meta)
          await Promise.race([
            wallet.update().catch(() => {}),
            new Promise((resolve) => setTimeout(resolve, 800))
          ])
          if (this._stuckWriterState(wallet)) {
            const repaired = await this.repairStuckWallet(meta, wallet).catch(() => null)
            if (!repaired) continue
            wallet = repaired
          }
          const applyState = wallet.base._applyState
          const signedInfo = applyState && applyState.system
            ? await applyState.system.getIndexedInfo(applyState.indexedLength)
            : null
          const localKey = wallet.base.local && wallet.base.local.key
          if (!localKey) continue
          const signed = !!(signedInfo && Array.isArray(signedInfo.indexers) &&
            signedInfo.indexers.some((i) => i.key && i.key.equals(localKey)))
          // Only an active signed writer may extend the signed set.
          if (!signed) continue

          const signedSet = new Set((signedInfo.indexers || [])
            .map((i) => i.key ? i.key.toString('hex') : null)
            .filter(Boolean))
          const heads = new Map()
          for (const idx of (wallet.base.system && wallet.base.system.indexers) || []) {
            if (idx && idx.key && idx.length) heads.set(idx.key.toString('hex'), idx.length)
          }
          for (const head of (wallet.base.system && wallet.base.system.heads) || []) {
            if (head && head.key && head.length) heads.set(head.key.toString('hex'), head.length)
          }

          // Auto-repair any previously bound writer that is missing from
          // writers/ (caused by older applyAddWriter not writing writers/<key>).
          for await (const entry of wallet.base.view.createReadStream({ gte: 'bindings/', lt: 'bindings0' })) {
            const key = String(entry.key || '')
            const writerKey = key.split('/')[1]
            const binding = entry.value
            if (!writerKey || !binding || !binding.account || !binding.pubKey || !binding.bindingSig) continue
            try {
              const hasWriter = await wallet.base.view.get('writers/' + writerKey)
              if (hasWriter) continue
              const repairTxId = 'repair-writer-' + writerKey.slice(0, 16)
              const existingRepair = await wallet.base.view.get('txids/' + repairTxId)
              if (existingRepair) continue
              if (!this._localWriterIdle(wallet)) continue
              await wallet.addWriter({
                account: binding.account,
                pubKey: binding.pubKey,
                writerKey,
                bindingSig: binding.bindingSig,
                txId: repairTxId
              })
              console.log(`[wallet] repaired missing writer ${writerKey.slice(0, 8)} for ${binding.account.slice(0, 8)}`)
              await Promise.race([
                wallet.update().catch(() => {}),
                new Promise((resolve) => setTimeout(resolve, 800))
              ])
              changed = true
            } catch {}
          }
          const members = await wallet.members()
          const writerMap = new Map()
          for await (const entry of wallet.base.view.createReadStream({ gte: 'writers/', lt: 'writers0' })) {
            const key = String(entry.key || '')
            const writerKey = key.split('/')[1]
            const account = entry.value && entry.value.account
            if (!writerKey || !account) continue
            if (!writerMap.has(account)) writerMap.set(account, [])
            writerMap.get(account).push(writerKey)
          }
          for (const member of members) {
            if (!member || member.account === this.identity.floID) continue
            for (const writerKey of writerMap.get(member.account) || []) {
              try {
                if (signedSet.has(writerKey)) continue
                const length = heads.get(writerKey) || 0
                if (!length) continue
                const bindingEntry = await wallet.base.view.get('bindings/' + writerKey)
                const binding = bindingEntry && bindingEntry.value
                if (!binding || !binding.bindingSig) continue
                // Retry when the writer first has a head. Once included in the
                // signed set, the check above stops further promotions.
                const txId = 'promote-' + writerKey.slice(0, 16) + '-' + length
                const existing = await wallet.base.view.get('txids/' + txId)
                if (existing) continue
                if (!this._localWriterIdle(wallet)) continue
                if (!(await this._writerCoreHas(wallet, writerKey, length))) continue
                await wallet.addWriter({
                  account: member.account,
                  pubKey: binding.pubKey,
                  writerKey,
                  bindingSig: binding.bindingSig,
                  txId
                })
                await Promise.race([
                  wallet.update().catch(() => {}),
                  new Promise((resolve) => setTimeout(resolve, 800))
                ])
                changed = true
              } catch {}
            }
          }
        } catch {}
      }
      return changed
    } finally {
      this.promotingIndexers = false
    }
  }

  async roleState () {
    const wallets = this.list()
    return {
      role: this.isAdmin ? 'issuer' : 'holder',
      adminId: ADMIN_FLO_ID,
      wallets,
      needsInvite: !this.isAdmin && wallets.length === 0
    }
  }

  async maybeRepairView (wallet) {
    try {
      if (!wallet || !wallet.base || !wallet.base.view || !wallet.base.core) return
      if (wallet.base.view.version > 1 || wallet.base.core.length <= 1) return
      console.log('[wallet] reset view detected ' + (wallet.base.key ? wallet.base.key.toString('hex').slice(0, 8) : '?') + ' system=' + wallet.base.core.length)
      await Promise.race([
        wallet.update().catch(() => {}),
        new Promise((resolve) => setTimeout(resolve, 1000))
      ])
      if (wallet.base.view.version > 1) return
      await Promise.race([
        wallet.base.forceFastForward().catch(() => {}),
        new Promise((resolve) => setTimeout(resolve, 15000))
      ])
      await Promise.race([
        wallet.update().catch(() => {}),
        new Promise((resolve) => setTimeout(resolve, 3000))
      ])
      console.log('[wallet] view repair result version=' + (wallet.base.view ? wallet.base.view.version : null) + ' system=' + (wallet.base.core ? wallet.base.core.length : null))
    } catch {}
  }

  async repairWallet (id) {
    const meta = this.getMeta(id)
    const wallet = this.opened.get(id) || await this.openMeta(meta)
    await Promise.race([
      wallet.update().catch(() => {}),
      new Promise((resolve) => setTimeout(resolve, 1000))
    ])
    if (this._stuckWriterState(wallet)) {
      const repaired = await this.repairStuckWallet(meta, wallet).catch(() => null)
      if (repaired) return this.debug(id)
    }
    await Promise.race([
      wallet.base.forceFastForward().catch(() => {}),
      new Promise((resolve) => setTimeout(resolve, 15000))
    ])
    await Promise.race([
      wallet.update().catch(() => {}),
      new Promise((resolve) => setTimeout(resolve, 3000))
    ])
    return this.debug(id)
  }

  async debug (id) {
    const meta = this.getMeta(id)
    const wallet = this.opened.get(id) || await this.openMeta(meta)
    const swarm = this.swarms.get(id)
    let indexers = null
    let indexedIndexers = null
    try {
      if (wallet.base.system && Array.isArray(wallet.base.system.indexers)) {
        indexers = wallet.base.system.indexers.map((i) => i.key ? i.key.toString('hex').slice(0, 8) : null)
      }
      if (wallet.base._applyState && wallet.base._applyState.system && typeof wallet.base._applyState.system.getIndexedInfo === 'function') {
        const info = await wallet.base._applyState.system.getIndexedInfo(wallet.base._applyState.indexedLength)
        if (info && Array.isArray(info.indexers)) indexedIndexers = info.indexers.map((i) => i.key ? i.key.toString('hex').slice(0, 8) : null)
      }
    } catch {}
    return {
      indexers,
      indexedIndexers,
      quorum: wallet.base._applyState ? wallet.base._applyState.quorum : null,
      manifestSigners: wallet.base.system && wallet.base.system.core && wallet.base.system.core.manifest ? wallet.base.system.core.manifest.signers.length : null,
      manifestQuorum: wallet.base.system && wallet.base.system.core && wallet.base.system.core.manifest ? wallet.base.system.core.manifest.quorum : null,
      viewFeedLength: wallet.base.view && wallet.base.view.feed ? wallet.base.view.feed.length : null,
      viewKey: wallet.base.view && wallet.base.view.feed && wallet.base.view.feed.key ? wallet.base.view.feed.key.toString('hex') : null,
      systemLength: wallet.base.core ? wallet.base.core.length : null,
      systemSignedLength: wallet.base.core ? wallet.base.core.signedLength : null,
      indexedLength: wallet.base._applyState ? wallet.base._applyState.indexedLength : null,
      localCheckpoint: wallet.base._applyState ? !!wallet.base._applyState.localCheckpoint : null,
      applyViews: wallet.base._applyState && Array.isArray(wallet.base._applyState.views)
        ? wallet.base._applyState.views.map((v) => ({
          name: v.name,
          key: v.key ? v.key.toString('hex') : null,
          length: v.length,
          coreLength: v.core ? v.core.length : null
        }))
        : null,
      id,
      writable: !!wallet.base.writable,
      isIndexer: !!wallet.base.isIndexer,
      localKey: wallet.base.local ? wallet.base.local.key.toString('hex') : null,
      localLength: wallet.base.local ? wallet.base.local.length : null,
      viewLength: wallet.base.view ? wallet.base.view.length : null,
      version: wallet.base.view ? wallet.base.view.version : null,
      connections: swarm ? swarm.connections.size : null,
      peers: swarm ? [...swarm.connections].map((conn) => conn.remotePublicKey ? conn.remotePublicKey.toString('hex').slice(0, 16) : null) : [],
      inflight: this.inflightOps.get(id) || 0,
      stalledForMs: this.stallSince.has(id) ? Date.now() - this.stallSince.get(id) : 0,
      lastVersionAt: this.lastVersionAt.get(id) || null,
      lastReconnectAt: this.lastReconnectAt.get(id) || null,
      swarm: !!swarm,
      discovery: this.discoveries.has(id),
      dhtOnline: !!(this.dht && this.dht.online),
      dhtFirewalled: this.dht ? !!this.dht.firewalled : null,
      swarmSuspended: swarm ? !!swarm.suspended : null,
      swarmDestroyed: swarm ? !!swarm.destroyed : null,
      discoveryKey: wallet.base.discoveryKey
        ? wallet.base.discoveryKey.toString('hex')
        : hcrypto.discoveryKey(wallet.base.key).toString('hex')
    }
  }

  async reconnect (id) {
    const meta = this.getMeta(id)
    const wallet = this.opened.get(id) || await this.openMeta(meta)
    const old = this.swarms.get(id)
    this.swarms.delete(id)
    this.discoveries.delete(id)
    this.lastRefresh.delete(id)
    this.stallSince.delete(id)
    this.lastReconnectAt.set(id, Date.now())
    if (old) {
      try { await Promise.race([old.destroy().catch(() => {}), new Promise((resolve) => setTimeout(resolve, 2500))]) } catch {}
    }
    await this.attachStore(wallet.store, wallet.base)
    return this.debug(id)
  }

  async deleteWallet (id) {
    const meta = this.getMeta(id)
    const key = meta.key || id
    const dirs = new Set()
    if (meta.dir) dirs.add(meta.dir)
    dirs.add('k-' + key.slice(0, 16))
    dirs.add('pub-' + key.slice(0, 16))
    for (const [token, wallet] of [...this.opened.entries()]) {
      if (token !== id && token !== key) continue
      try { await Promise.race([wallet.close(), new Promise((resolve) => setTimeout(resolve, 1500))]) } catch {}
      this.opened.delete(token)
    }
    for (const [token, swarm] of [...this.swarms.entries()]) {
      if (token !== id && token !== key) continue
      try { await Promise.race([swarm.destroy(), new Promise((resolve) => setTimeout(resolve, 1500))]) } catch {}
      this.swarms.delete(token)
    }
    for (const map of [this.discoveries, this.syncVersions, this.inflightOps, this.stallSince, this.lastVersionAt, this.lastReconnectAt, this.autoJoinChecked]) {
      map.delete(id)
      map.delete(key)
    }
    try { await this.closePublicWallet(key) } catch {}
    this.metas = this.metas.filter((m) => m.id !== id && m.id !== key)
    this.pending = (this.pending || []).filter((p) => p.id !== id && p.id !== key)
    if (this.ignored) {
      this.ignored.add(key)
      this.ignored.add(id)
      this.saveIgnored()
    }
    this.save()
    this.savePending()
    try {
      for (const name of fs.readdirSync(this.root)) {
        if (dirs.has(name) || name.startsWith('k-' + key.slice(0, 16)) || name.startsWith('pub-' + key.slice(0, 16))) {
          try { fs.rmSync(path.join(this.root, name), { recursive: true, force: true }) } catch {}
        }
      }
    } catch {}
    return { ok: true, id, key }
  }

  async resetWalletStorage (id) {
    const meta = this.getMeta(id)
    const wallet = this.opened.get(id)
    if (wallet) {
      try { await wallet.close() } catch {}
      this.opened.delete(id)
    }
    const swarm = this.swarms.get(id)
    if (swarm) {
      try { await swarm.destroy() } catch {}
      this.swarms.delete(id)
    }
    this.discoveries.delete(id)
    this.syncVersions.delete(id)
    this.inflightOps.delete(id)
    this.stallSince.delete(id)
    this.lastVersionAt.delete(id)
    this.lastReconnectAt.delete(id)
    try {
      if (meta.dir) fs.rmSync(path.join(this.root, meta.dir), { recursive: true, force: true })
    } catch (err) {
      return { error: err.message }
    }
    const st = await this.stateByKey(meta.key, meta.assetId, meta.name, meta.writerKey, meta.writerSecret)
    return { balance: st.balance, supply: st.supply, members: st.members.length, canWrite: st.canWrite }
  }

  async close () {
    this._bgBackupClosing = true
    if (this._bgBackupTimer) {
      clearTimeout(this._bgBackupTimer)
      this._bgBackupTimer = null
    }
    this._bgBackupDirty.clear()
    for (const swarm of this.swarms.values()) {
      try { await swarm.destroy() } catch {}
    }
    this.swarms.clear()
    this.discoveries.clear()
    this.lastRefresh.clear()
    for (const swarm of this.publicSwarms.values()) {
      try { await swarm.destroy() } catch {}
    }
    this.publicSwarms.clear()
    if (this.directorySwarm) {
      try { await this.directorySwarm.destroy() } catch {}
      this.directorySwarm = null
    }
    for (const wallet of this.opened.values()) {
      try { await wallet.close() } catch {}
    }
    this.opened.clear()
    for (const wallet of this.publicOpened.values()) {
      try { await wallet.close() } catch {}
    }
    this.publicOpened.clear()
    if (this.directoryStore) {
      try { await this.directoryStore.close() } catch {}
      this.directoryStore = null
    }
    if (this.dht && this._ownsDht) {
      try { await this.dht.destroy() } catch {}
      this.dht = null
    }
    this.metas = []
    this.readyPromise = null
  }
}

module.exports = {
  WalletService,
  safe,
  ADMIN_FLO_ID,
  BACKUP_FORMAT_V2,
  BACKUP_LIB_VERSIONS,
  checkBackupVersions,
  buildPrunedWalletBackup,
  restorePrunedWalletBackup
}
