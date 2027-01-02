'use strict'

// Credits wallet backend: one Autobase ledger per wallet, dynamic holders, and
// the operations a wallet UI needs (create, add user, issue, transfer,
// balance, history).

const Corestore = require('corestore')
const { createLedger } = require('./autobase')
const {
  signOperation,
  signBinding,
  computeOpId,
  isAmount
} = require('./codec')

const APP = 'ledger'

class Wallet {
  constructor ({ name, dir, store, base, identity, assetId, cap, decimals = 0 }) {
    this.name = name
    this.dir = dir
    this.store = store
    this.base = base
    this.identity = identity
    this.assetId = assetId
    this.cap = cap
    this.decimalsSetting = Number(decimals) || 0
    this._queue = Promise.resolve()
    this._issuerAccount = null
  }

  _enqueue (fn) {
    const run = this._queue.then(fn, fn)
    this._queue = run.then(() => {}, () => {})
    return run
  }

  _requireTxId (txId) {
    if (typeof txId !== 'string' || !txId) throw new Error('txId is required')
    return txId
  }

  async _confirmTx (txId, label, attempts = 6) {
    if (typeof txId !== 'string' || !txId) throw new Error('txId is required')
    await Promise.race([
      this.base.update().catch(() => {}),
      new Promise((resolve) => setTimeout(resolve, 2000))
    ])
    let found = null
    for (let attempt = 0; attempt < attempts; attempt += 1) {
      const tx = await this.base.view.get('txids/' + txId)
      if (tx && tx.value) {
        found = tx.value
        if (found.status === 'rejected') throw new Error(label + ' rejected: ' + (found.code || 'unknown'))
        if (found.status === 'accepted') return found
      }
      if (attempt < attempts - 1) {
        await Promise.race([
          this.base.update().catch(() => {}),
          new Promise((resolve) => setTimeout(resolve, 800))
        ])
      }
    }
    if (!found) throw new Error(label + ' not confirmed')
  }

  get key () { return this.base.key }
  get ledgerKey () { return this.base.key.toString('hex') }
  get writable () { return this.base.writable }
  get issuerAccount () { return this._issuerAccount || this.identity.floID }

  _op (fields) {
    const body = {
      v: 1,
      ledgerKey: this.ledgerKey,
      app: APP,
      ...fields
    }
    return signOperation({ ...body, opId: computeOpId(body) }, this.identity.privKey)
  }

  async update () {
    await this.base.update()
    try {
      const entry = await this.base.view.get('meta/issuerAccount')
      if (entry && typeof entry.value === 'string' && entry.value) this._issuerAccount = entry.value
    } catch {}
  }

  async decimals () {
    const entry = await this.base.view.get('meta/decimals')
    const n = entry ? Number(entry.value) : 0
    return Number.isInteger(n) && n >= 0 ? n : 0
  }

  async _assetId () {
    if (!this.assetId) {
      const entry = await this.base.view.get('meta/assetId')
      if (entry) this.assetId = entry.value
    }
    return this.assetId
  }

  static async create ({ dir, identity, name, assetId, cap = '1000000', decimals = 0 }) {
    if (typeof assetId !== 'string' || !assetId) throw new Error('assetId is required')
    if (!isAmount(String(cap))) throw new Error('cap must be a positive integer')
    const dec = decimals === undefined ? 0 : decimals
    if (typeof dec !== 'number' || !Number.isInteger(dec) || dec < 0 || dec > 18) {
      throw new Error('decimals must be an integer between 0 and 18')
    }
    let store = null
    let base = null
    try {
      store = new Corestore(dir)
      base = createLedger(store, null)
      await base.ready()
      const wallet = new Wallet({ name, dir, store, base, identity, assetId, cap: String(cap), decimals: dec })
      await wallet._genesis()
      return wallet
    } catch (err) {
      try { if (base) await base.close() } catch {}
      try { if (store) await store.close() } catch {}
      throw err
    }
  }

  static async open ({ dir, key, identity, name = 'wallet', keyPair = null, setup = null, onProgress = null }) {
    let store = null
    let base = null
    try {
      onProgress?.('open:corestore')
      store = new Corestore(dir)
      onProgress?.('open:ledger')
      base = createLedger(store, key, keyPair ? { keyPair } : {})
      if (setup) await setup({ store, base })
      onProgress?.('open:setup-done')
      await base.ready()
      onProgress?.('open:ready')
      const wallet = new Wallet({
        name,
        dir,
        store,
        base,
        identity,
        assetId: null,
        cap: null
      })
      try {
        const issuer = await base.view.get('meta/issuerAccount')
        if (issuer && typeof issuer.value === 'string' && issuer.value) wallet._issuerAccount = issuer.value
      } catch {}
      return wallet
    } catch (err) {
      try { if (base) await base.close() } catch {}
      try { if (store) await store.close() } catch {}
      throw err
    }
  }

  async _genesis () {
    const member = {
      account: this.identity.floID,
      pubKey: this.identity.pubKey,
      writerKey: this.base.local.key.toString('hex'),
      role: 'issuer'
    }
    const op = this._op({
      type: 'GENESIS',
      assetId: this.assetId,
      cap: this.cap,
      decimals: this.decimalsSetting,
      issuerAccount: this.identity.floID,
      policyVersion: 1,
      signer: this.identity.floID,
      members: [member]
    })
    await this.base.append(op)
    await this.base.update()
    const initialized = await this.base.view.get('meta/initialized')
    if (!initialized) throw new Error('genesis rejected or not confirmed')
  }

  /** Issuer admits a holder after the holder opened the wallet and got a writer key. */
  async addMember ({ identity, writerKey, txId, role = 'holder' }) {
    return this._enqueue(async () => {
      if (role !== 'holder' && role !== 'allocator') throw new Error('invalid member role')
      this._requireTxId(txId)
      const bindingSig = signBinding(this.ledgerKey, identity.floID, identity.pubKey, writerKey, identity.privKey)
      const op = this._op({
        type: 'ADD_MEMBER',
        txId,
        ts: Date.now(),
        account: identity.floID,
        pubKey: identity.pubKey,
        writerKey,
        role,
        bindingSig,
        signer: this.identity.floID
      })
      await this.base.append(op)
      await this._confirmTx(txId, 'member update')
    })
  }

  /** Issuer promotes/demotes an existing member between holder and allocator. */
  async setRole ({ account, role, txId }) {
    return this._enqueue(async () => {
      if (role !== 'holder' && role !== 'allocator') throw new Error('invalid member role')
      this._requireTxId(txId)
      if (typeof account !== 'string' || !account) throw new Error('account is required')
      const op = this._op({
        type: 'SET_ROLE',
        txId,
        ts: Date.now(),
        account,
        role,
        signer: this.identity.floID
      })
      await this.base.append(op)
      await this._confirmTx(txId, 'role update')
    })
  }

  /** Issuer re-registers an existing writer with Autobase (repair path). */
  async addWriter ({ account, pubKey, writerKey, bindingSig, txId }) {
    return this._enqueue(async () => {
      this._requireTxId(txId)
      const op = this._op({
        type: 'ADD_WRITER',
        txId,
        ts: Date.now(),
        account,
        pubKey,
        writerKey,
        bindingSig,
        signer: this.identity.floID
      })
      await this.base.append(op)
      await this._confirmTx(txId, 'writer update')
    })
  }

  /** Issuer admits a holder using a binding signature produced by the holder. */
  async addMemberWithBinding ({ account, pubKey, writerKey, bindingSig, txId, role = 'holder' }) {
    return this._enqueue(async () => {
      if (role !== 'holder' && role !== 'allocator') throw new Error('invalid member role')
      this._requireTxId(txId)
      const op = this._op({
        type: 'ADD_MEMBER',
        txId,
        ts: Date.now(),
        account,
        pubKey,
        writerKey,
        role,
        bindingSig,
        signer: this.identity.floID
      })
      await this.base.append(op)
      await this._confirmTx(txId, 'member update')
    })
  }

  async members () {
    const out = []
    for await (const entry of this.base.view.createReadStream({ gte: 'accounts/', lt: 'accounts0' })) {
      out.push(entry.value)
    }
    return out
  }

  async issue ({ to, amount, txId, issueNonce }) {
    return this._enqueue(async () => {
      this._requireTxId(txId)
      if (!issueNonce) {
        issueNonce = Date.now().toString(36) + '-' + Math.random().toString(36).slice(2)
      }
      const op = this._op({
        type: 'ISSUE',
        assetId: await this._assetId(),
        txId,
        issueNonce,
        to,
        amount,
        signer: this.identity.floID
      })
      await this.base.append(op)
      await this._confirmTx(txId, 'issue')
    })
  }

  async transfer ({ to, amount, txId, nonce, onProgress }) {
    return this._enqueue(async () => {
      const from = this.identity.floID
      this._requireTxId(txId)
      onProgress?.('transfer:sync')
      await Promise.race([
        this.base.update().catch(() => {}),
        new Promise((resolve) => setTimeout(resolve, 2000))
      ])
      onProgress?.('transfer:sync-done')
      const checkIndexer = () => {
        const key = this.base.local ? this.base.local.key.toString('hex') : null
        const list = this.base.system && Array.isArray(this.base.system.indexers) ? this.base.system.indexers : []
        return { localKey: key, listed: !!key && list.some((i) => i.key && i.key.toString('hex') === key) }
      }
      let membership = checkIndexer()
      if (!membership.listed) {
        for (let attempt = 0; attempt < 6 && !membership.listed; attempt += 1) {
          await new Promise((resolve) => setTimeout(resolve, 400))
          await Promise.race([
            this.base.update().catch(() => {}),
            new Promise((resolve) => setTimeout(resolve, 700))
          ])
          membership = checkIndexer()
        }
      }
      if (!membership.listed) {
        throw new Error('Wallet is still syncing its membership. Wait for the wallet to finish syncing and try again.')
      }
      onProgress?.('transfer:nonce')
      if (nonce === undefined) nonce = await this.nonce(from)
      onProgress?.('transfer:nonce-done')
      const op = this._op({
        type: 'TRANSFER',
        assetId: await this._assetId(),
        txId,
        from,
        to,
        amount,
        nonce,
        signer: from
      })
      onProgress?.('transfer:append')
      await this.base.append(op)
      onProgress?.('transfer:appended')
      await this._confirmTx(txId, 'transfer', 6)
      onProgress?.('transfer:updated')
    })
  }

  async balance (account) {
    const assetId = await this._assetId()
    const entry = await this.base.view.get(`balances/${assetId}/${account}`)
    return entry ? entry.value : '0'
  }

  async supply () {
    const assetId = await this._assetId()
    const entry = await this.base.view.get(`supply/${assetId}`)
    return entry ? entry.value : '0'
  }

  async cap () {
    const entry = await this.base.view.get('meta/cap')
    return entry ? entry.value : null
  }

  async nonce (account) {
    const entry = await this.base.view.get(`nonces/${account}`)
    return entry ? Number(entry.value) : 0
  }

  async history (account) {
    const entries = []
    for await (const entry of this.base.view.createReadStream({ gte: 'transactions/', lt: 'transactions0' })) {
      const tx = entry.value
      if (!tx) continue
      if (account && tx.from !== account && tx.to !== account && tx.account !== account) continue
      entries.push({ key: String(entry.key || tx.txId || ''), tx })
    }
    entries.sort((a, b) => {
      const aSeq = typeof a.tx.seq === 'number' ? a.tx.seq : 0
      const bSeq = typeof b.tx.seq === 'number' ? b.tx.seq : 0
      if (aSeq !== bSeq) return aSeq - bSeq
      return a.key.localeCompare(b.key)
    })
    return entries.map((entry) => entry.tx)
  }

  async close () {
    try { await this.base.close() } catch {}
    try { await this.store.close() } catch {}
  }
}

module.exports = { Wallet }
