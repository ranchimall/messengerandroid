'use strict'

// Credits wallet backend: one Autobase ledger per wallet, dynamic holders, and
// the operations a wallet UI needs (create, add user, issue, transfer,
// balance, history).

const Corestore = require('corestore')
const { createLedger } = require('./autobase')
const {
  signOperation,
  signBinding,
  computeOpId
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
  }

  get key () { return this.base.key }
  get ledgerKey () { return this.base.key.toString('hex') }
  get writable () { return this.base.writable }
  get issuerAccount () { return this.identity.floID }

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
    const dec = Number(decimals)
    if (!Number.isInteger(dec) || dec < 0 || dec > 18) throw new Error('decimals must be an integer between 0 and 18')
    const store = new Corestore(dir)
    const base = createLedger(store, null)
    await base.ready()
    const wallet = new Wallet({ name, dir, store, base, identity, assetId, cap, decimals: dec })
    await wallet._genesis()
    return wallet
  }

  static async open ({ dir, key, identity, name = 'wallet', keyPair = null, setup = null, onProgress = null }) {
    onProgress?.('open:corestore')
    const store = new Corestore(dir)
    onProgress?.('open:ledger')
    const base = createLedger(store, key, keyPair ? { keyPair } : {})
    if (setup) await setup({ store, base })
    onProgress?.('open:setup-done')
    await base.ready()
    onProgress?.('open:ready')
    return new Wallet({
      name,
      dir,
      store,
      base,
      identity,
      assetId: null,
      cap: null
    })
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
  }

  /** Issuer admits a holder after the holder opened the wallet and got a writer key. */
  async addMember ({ identity, writerKey, txId, role = 'holder' }) {
    if (role !== 'holder' && role !== 'allocator') throw new Error('invalid member role')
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
    await this.base.update()
  }

  /** Issuer promotes/demotes an existing member between holder and allocator. */
  async setRole ({ account, role, txId }) {
    if (role !== 'holder' && role !== 'allocator') throw new Error('invalid member role')
    const op = this._op({
      type: 'SET_ROLE',
      txId,
      ts: Date.now(),
      account,
      role,
      signer: this.identity.floID
    })
    await this.base.append(op)
    await Promise.race([
      this.base.update().catch(() => {}),
      new Promise((resolve) => setTimeout(resolve, 2000))
    ])
    let found = null
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const tx = await this.base.view.get('txids/' + txId)
      if (tx && tx.value) {
        found = tx.value
        if (found.status === 'rejected') throw new Error('role update rejected: ' + (found.code || 'unknown'))
        if (found.status === 'accepted') return
      }
      await Promise.race([
        this.base.update().catch(() => {}),
        new Promise((resolve) => setTimeout(resolve, 800))
      ])
    }
    if (!found) throw new Error('role update not confirmed')
  }

  /** Issuer re-registers an existing writer with Autobase (repair path). */
  async addWriter ({ account, pubKey, writerKey, bindingSig, txId }) {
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
    await this.base.update()
  }

  /** Issuer admits a holder using a binding signature produced by the holder. */
  async addMemberWithBinding ({ account, pubKey, writerKey, bindingSig, txId, role = 'holder' }) {
    if (role !== 'holder' && role !== 'allocator') throw new Error('invalid member role')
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
    // Do not block approval on a full view refresh; the member is in the log
    // and will be indexed by the next update.
  }

  async members () {
    const out = []
    for await (const entry of this.base.view.createReadStream({ gte: 'accounts/', lt: 'accounts0' })) {
      out.push(entry.value)
    }
    return out
  }

  async issue ({ to, amount, txId, issueNonce }) {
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
    await Promise.race([
      this.base.update().catch(() => {}),
      new Promise((resolve) => setTimeout(resolve, 2000))
    ])
    let found = null
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const tx = await this.base.view.get('txids/' + txId)
      if (tx && tx.value) {
        found = tx.value
        if (found.status === 'rejected') throw new Error('issue rejected: ' + (found.code || 'unknown'))
        if (found.status === 'accepted') return
      }
      await Promise.race([
        this.base.update().catch(() => {}),
        new Promise((resolve) => setTimeout(resolve, 800))
      ])
    }
    if (!found) throw new Error('issue not confirmed')
  }

  async transfer ({ to, amount, txId, nonce, onProgress }) {
    const from = this.identity.floID
    onProgress?.('transfer:sync')
    await Promise.race([
      this.base.update().catch(() => {}),
      new Promise((resolve) => setTimeout(resolve, 2000))
    ])
    onProgress?.('transfer:sync-done')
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
    const localKey = membership.localKey
    await this.base.append(op)
    onProgress?.('transfer:appended')
    await Promise.race([
      this.base.update().catch(() => {}),
      new Promise((resolve) => setTimeout(resolve, 2000))
    ])
    onProgress?.('transfer:updated')
    const writerRec = localKey ? await this.base.view.get('writers/' + localKey).catch(() => null) : null
    let lastStatus = 'missing'
    for (let attempt = 0; attempt < 6; attempt += 1) {
      try {
        const tx = await this.base.view.get('txids/' + txId)
        if (tx && tx.value) {
          lastStatus = tx.value.status + (tx.value.code ? ':' + tx.value.code : '')
          if (tx.value.status === 'rejected') {
            console.log(`[wallet] transfer-diag txId=${txId} nonce=${nonce} local=${localKey && localKey.slice(0,8)} writer=${!!writerRec} ver=${this.base.view && this.base.view.version} len=${this.base.local && this.base.local.length} status=${lastStatus}`)
            throw new Error('transfer rejected: ' + (tx.value.code || 'unknown'))
          }
          if (tx.value.status === 'accepted') {
            console.log(`[wallet] transfer-diag txId=${txId} nonce=${nonce} local=${localKey && localKey.slice(0,8)} writer=${!!writerRec} ver=${this.base.view && this.base.view.version} len=${this.base.local && this.base.local.length} status=accepted`)
            return
          }
        }
      } catch (err) {
        if (/^transfer rejected/.test(err.message || '')) throw err
      }
      if (attempt < 5) {
        await new Promise((resolve) => setTimeout(resolve, 400))
        await Promise.race([
          this.base.update().catch(() => {}),
          new Promise((resolve) => setTimeout(resolve, 800))
        ])
      }
    }
    console.log(`[wallet] transfer-diag txId=${txId} nonce=${nonce} local=${localKey && localKey.slice(0,8)} writer=${!!writerRec} ver=${this.base.view && this.base.view.version} len=${this.base.local && this.base.local.length} status=${lastStatus}`)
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
    const out = []
    for await (const entry of this.base.view.createReadStream({ gte: 'transactions/', lt: 'transactions0' })) {
      const tx = entry.value
      if (!tx) continue
      if (account && tx.from !== account && tx.to !== account && tx.account !== account) continue
      out.push(tx)
    }
    return out
  }

  async close () {
    try { await this.base.close() } catch {}
    try { await this.store.close() } catch {}
  }
}

module.exports = { Wallet }
