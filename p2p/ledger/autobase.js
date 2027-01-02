'use strict'

const Autobase = require('autobase')
const AutoStore = require('autobase/lib/store')
const Hyperbee = require('hyperbee')
const b4a = require('b4a')
const c = require('compact-encoding')

const BINARY_ENCODING = c.from('binary')

// A local writer that has already consumed every node it loaded, but whose
// core still has tail blocks that cannot be loaded because their dependency
// writer data is missing locally (e.g. after restoring a partial backup with
// another writer offline). Autobase's append loop then spins forever because
// localWriter.idle() stays false and the drain cannot make progress.
function isStuckLocalWriter (base) {
  const w = base.localWriter
  return !!(
    w &&
    !w.closed &&
    w.opened !== false &&
    w.core &&
    w.available === w.length &&
    w.core.length > w.length
  )
}

function stuckLocalWriterError (base) {
  const w = base.localWriter
  const pending = w && w.core ? w.core.length - w.length : 0
  const err = new Error(
    `Wallet local writer has ${pending} unapplied tail blocks waiting for peer data; reopen the wallet to repair`
  )
  err.code = 'ELEDGERSTUCK'
  err.localLength = w && w.core ? w.core.length : null
  err.processedLength = w ? w.length : null
  return err
}

function yieldToEventLoop () {
  return new Promise((resolve) => setTimeout(resolve, 0))
}

function normalizeValue (encoding, value) {
  const state = { buffer: null, start: 0, end: 0 }
  encoding.preencode(state, value)
  state.buffer = b4a.allocUnsafe(state.end)
  encoding.encode(state, value)
  state.start = 0
  return encoding.decode(state)
}

// Guard append/_appendBatch so a stuck local writer cannot freeze the event
// loop in an unbounded microtask/tight loop. Fails with ELEDGERSTUCK instead.
function guardAppend (base) {
  const originalAppend = base.append
  base.append = async function (value, opts) {
    if (!this._interrupting && this.opened !== false && isStuckLocalWriter(this)) {
      try { await this.update() } catch {}
      if (!this._interrupting && isStuckLocalWriter(this) && this.linearizer && this.linearizer.updated === false) {
        throw stuckLocalWriterError(this)
      }
    }
    return originalAppend.call(this, value, opts)
  }

  base._appendBatch = async function (value, opts) {
    if (this._interrupting) throw new Error('Autobase is closing')
    if (value && this.valueEncoding !== BINARY_ENCODING) {
      value = normalizeValue(this.valueEncoding, value)
    }

    const optimistic = !!opts && !!opts.optimistic && !!value
    if (
      !optimistic &&
      (this.localWriter === null || (this.localWriter.isRemoved && value !== null))
    ) {
      throw new Error('Not writable')
    }

    const prevWasNull = this._appending === null
    const prevAppending = prevWasNull ? null : this._appending.slice()
    if (this._appending === null) this._appending = []

    let len = 0
    if (Array.isArray(value)) {
      for (const v of value) len = this._append(v)
    } else {
      len = this._append(value)
    }

    const mine = this._appending
    const afterMine = mine.slice()
    const localLength = this.local.length

    if (optimistic) this._optimistic = this._appending.length - 1
    const target = this._appended + this._appending.length

    const rollback = () => {
      if (this._appending !== mine) return
      if (this._appended >= target) return
      if (mine.length !== afterMine.length) return
      for (let i = 0; i < afterMine.length; i++) {
        if (mine[i] !== afterMine[i]) return
      }
      if (prevWasNull) this._appending = null
      else this._appending = prevAppending
    }

    try {
      if (this._advancing) await this._advancing
      let runs = 0
      let idleRounds = 0
      const started = Date.now()

      while (this._appended < target && !this._interrupting) {
        const before = this._appended
        await this._bump()
        if (this._appended >= target) break
        if (this._appended !== before) idleRounds = 0
        else idleRounds++
        if (runs++ >= 16 && this.localWriter && this.localWriter.idle()) break
        if (idleRounds >= 2 && isStuckLocalWriter(this) && this.linearizer && this.linearizer.updated === false) {
          throw stuckLocalWriterError(this)
        }
        if (idleRounds >= 6) {
          idleRounds = 0
          await yieldToEventLoop()
          if (Date.now() - started > 10000) {
            const err = new Error('Wallet append timed out waiting for the local writer to flush')
            err.code = 'ELEDGERSTUCK'
            throw err
          }
        }
      }

      if (this._advancing) await this._advancing
      if (this._interrupting) throw new Error('Autobase is closing')
      return localLength + len
    } catch (err) {
      rollback()
      throw err
    }
  }
}

// The credits ledger uses a 1-of-N signer policy. The override must be active
// during the Autobase constructor and every later view/system migration.
let constructingQuorumOne = false
const originalCreateManifest = AutoStore.prototype._createManifest
AutoStore.prototype._createManifest = function (...args) {
  const manifest = originalCreateManifest.apply(this, args)
  const quorumOne = constructingQuorumOne || !!(this.base && this.base._quorumOneLedger)
  if (quorumOne && manifest && Array.isArray(manifest.signers) && manifest.signers.length > 0) {
    manifest.quorum = 1
  }
  return manifest
}

const { createDatabase } = require('./framework')
const ledger = require('./apps/ledger')
const contacts = require('./apps/contacts')
const appstore = require('./apps/appstore')

/**
 * Create/open a ledger Autobase.
 *
 * The view is a Hyperbee; every node is passed to the deterministic ledger
 * engine, which only writes accepted operations (and rejection audits) into
 * the view. Autobase guarantees every peer applies the same nodes in the same
 * order, including after reorders.
 */
function createDatabaseBase (store, app, bootstrapKey = null, options = {}) {
  const database = createDatabase(app)

  function open (viewStore) {
    // Autobase assigns the return value to base.view synchronously. A plain
    // Hyperbee is the supported shape; its methods handle readiness, and its
    // writes land in the view session Autobase commits per apply.
    return new Hyperbee(
      viewStore.get({ name: 'ledger-view' }),
      { keyEncoding: 'utf-8', valueEncoding: 'json' }
    )
  }

  async function apply (nodes, view, host) {
    const ledgerKey = host && host.base && host.base.key
      ? host.base.key.toString('hex')
      : options.ledgerKey || null

    for (const node of nodes) {
      try {
        if (options.allowUnsignedAddWriter === true && node.value && node.value.addWriter) {
          let key = node.value.addWriter
          if (typeof key === 'string') key = Buffer.from(key, 'hex')
          else if (key && typeof key === 'object' && key.type === 'Buffer' && Array.isArray(key.data)) {
            key = Buffer.from(key.data)
          }
          console.log(`[wallet] unsigned-add-writer from=${node.from.key.toString('hex').slice(0, 8)} added=${key.toString('hex').slice(0, 8)}`)
          await host.addWriter(key, { indexer: true })
          continue
        }
        const writerKey = node.from.key.toString('hex')
        const res = await database.applyOperation(view, node.value, writerKey, host, ledgerKey)
        if (node.value && node.value.type === 'TRANSFER') {
          console.log(`[wallet] apply-tx txId=${node.value.txId} from=${writerKey.slice(0, 8)} status=${res && res.status} code=${res && res.code || '-'}`)
        }
      } catch (err) {
        console.log(`[wallet] apply-err type=${node && node.value && node.value.type} err=${err && err.message ? err.message : err}`)
        // A malformed node must never make apply throw: every peer replays it.
        // The engine records deterministic rejections for well-formed ops; this
        // catch is the last line of defence for corrupt input.
        if (options.onApplyError) options.onApplyError(err, node)
      }
    }
  }

  const quorumOne = !!options.quorumOne
  if (quorumOne) constructingQuorumOne = true
  let base
  try {
    base = new Autobase(store, bootstrapKey, {
      valueEncoding: 'json',
      open,
      apply,
      optimistic: true,
      ackInterval: 0,
      ...(options.keyPair ? { keyPair: options.keyPair } : {})
    })
  } finally {
    constructingQuorumOne = false
  }
  if (quorumOne) base._quorumOneLedger = true
  guardAppend(base)
  return base
}

function createLedger (store, bootstrapKey = null, options = {}) {
  return createDatabaseBase(store, ledger, bootstrapKey, {
    ...options,
    allowUnsignedAddWriter: false,
    quorumOne: options.quorumOne !== false
  })
}

function createContacts (store, bootstrapKey = null, options = {}) {
  return createDatabaseBase(store, contacts, bootstrapKey, options)
}

function createAppstore (store, bootstrapKey = null, options = {}) {
  return createDatabaseBase(store, appstore, bootstrapKey, options)
}

module.exports = { createDatabaseBase, createLedger, createContacts, createAppstore }
