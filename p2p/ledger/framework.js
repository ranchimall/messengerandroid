'use strict'

// Generic shared-state engine.
//
// The framework owns everything that is independent of the data type:
//   - ledger/domain binding and schema version
//   - content-derived operation ids and deduplication
//   - authenticated writer -> account -> signature checks
//   - genesis accounts/writers, writer admission (ADD_WRITER)
//   - accepted/rejected audit records
//
// A data app only supplies its genesis config and its own rules/state writes:
//   { name, init(op, ctx), apply(view, op, ctx) }
//
// An app is bound to one database/base, so its keys cannot collide with
// another app's keys.

const b4a = require('b4a')

const {
  verifyOperation,
  verifyBinding,
  computeOpId,
  floIDFor,
  isHexKey
} = require('./codec')
const REJECTIONS = require('./codes')

async function read (view, key) {
  const entry = await view.get(key)
  return entry ? entry.value : null
}

async function write (view, entries) {
  // Autobase commits the view session per apply; write directly (Hyperbee
  // batches created inside apply are not visible in this Autobase version).
  for (const [key, value] of entries) {
    if (value === null) await view.del(key)
    else await view.put(key, value)
  }
}

async function reject (view, txId, code, op = null) {
  if (txId && await read(view, `txids/${txId}`)) {
    return { status: 'rejected', code: REJECTIONS.DUPLICATE_TX }
  }
  if (op && op.opId && await read(view, `opids/${op.opId}`)) {
    return { status: 'rejected', code: REJECTIONS.DUPLICATE_TX }
  }

  const writes = []
  if (txId) {
    writes.push([`txids/${txId}`, { status: 'rejected', code, type: op && op.type ? op.type : null }])
    writes.push([`rejections/${txId}`, { code, type: op && op.type ? op.type : null }])
  }
  if (op && op.opId) {
    writes.push([`opids/${op.opId}`, { status: 'rejected', code, type: op.type || null }])
  }
  if (writes.length) await write(view, writes)
  return { status: 'rejected', code }
}

async function applyGenesis (view, op, app, ledgerKey) {
  if (op.ledgerKey !== ledgerKey) return { status: 'rejected', code: REJECTIONS.WRONG_LEDGER }
  if (await read(view, 'meta/initialized')) {
    return { status: 'rejected', code: REJECTIONS.ALREADY_INITIALIZED }
  }
  if (op.v !== 1) return { status: 'rejected', code: REJECTIONS.BAD_SCHEMA }
  if (!Array.isArray(op.members) || op.members.length === 0) {
    return { status: 'rejected', code: REJECTIONS.INVALID_GENESIS }
  }

  const accounts = new Map()
  const writers = new Map()

  for (const member of op.members) {
    if (!member || typeof member !== 'object') return { status: 'rejected', code: REJECTIONS.INVALID_GENESIS }
    if (!isHexKey(member.writerKey) || typeof member.pubKey !== 'string') {
      return { status: 'rejected', code: REJECTIONS.INVALID_GENESIS }
    }
    if (floIDFor(member.pubKey) !== member.account) {
      return { status: 'rejected', code: REJECTIONS.INVALID_GENESIS }
    }
    if (accounts.has(member.account) || writers.has(member.writerKey)) {
      return { status: 'rejected', code: REJECTIONS.DUPLICATE_MEMBER }
    }
    if (member.role !== 'issuer' && member.role !== 'holder' && member.role !== 'allocator') {
      return { status: 'rejected', code: REJECTIONS.INVALID_GENESIS }
    }
    accounts.set(member.account, member)
    writers.set(member.writerKey, member.account)
  }

  const issuer = [...accounts.values()].find((member) => member.role === 'issuer')
  if (!issuer || issuer.account !== op.issuerAccount) {
    return { status: 'rejected', code: REJECTIONS.INVALID_GENESIS }
  }
  if (!verifyOperation(op, issuer.pubKey)) {
    return { status: 'rejected', code: REJECTIONS.BAD_SIGNATURE }
  }

  const entries = [
    ['meta/initialized', true],
    ['meta/app', app.name],
    ['meta/issuerAccount', issuer.account],
    ['meta/policyVersion', String(op.policyVersion || 1)]
  ]

  for (const member of accounts.values()) {
    entries.push([`accounts/${member.account}`, {
      account: member.account,
      pubKey: member.pubKey,
      role: member.role,
      active: true
    }])
    entries.push([`writers/${member.writerKey}`, { account: member.account }])
  }

  const initialized = await app.init(op, {
    ledgerKey,
    issuerAccount: issuer.account,
    read: (key) => read(view, key)
  })
  if (!initialized || !initialized.ok) {
    return { status: 'rejected', code: initialized && initialized.code ? initialized.code : REJECTIONS.INVALID_GENESIS }
  }
  if (Array.isArray(initialized.writes)) entries.push(...initialized.writes)

  await write(view, entries)
  return { status: 'accepted', type: 'GENESIS', assetId: op.assetId }
}

async function applyAddMember (view, op, ctx, host) {
  // The issuer and any existing active writer may admit a new holder. Only the
  // issuer may grant the allocator role (issue credits).
  const role = op.role === undefined ? 'holder' : op.role
  if (role !== 'holder' && role !== 'allocator') return reject(view, op.txId, REJECTIONS.BAD_ROLE, op)
  if (role === 'allocator' && ctx.signer !== ctx.issuerAccount) {
    return reject(view, op.txId, REJECTIONS.NOT_ISSUER, op)
  }
  if (!isHexKey(op.writerKey)) return reject(view, op.txId, REJECTIONS.BAD_WRITER_KEY, op)
  if (typeof op.account !== 'string' || typeof op.pubKey !== 'string') {
    return reject(view, op.txId, REJECTIONS.MISSING_BINDING, op)
  }
  if (floIDFor(op.pubKey) !== op.account) {
    return reject(view, op.txId, REJECTIONS.BAD_BINDING, op)
  }
  if (await read(view, `accounts/${op.account}`) || await read(view, `writers/${op.writerKey}`)) {
    return reject(view, op.txId, REJECTIONS.DUPLICATE_MEMBER, op)
  }
  if (typeof op.bindingSig !== 'string' ||
      !verifyBinding(ctx.ledgerKey, op.account, op.pubKey, op.writerKey, op.bindingSig)) {
    return reject(view, op.txId, REJECTIONS.BAD_BINDING, op)
  }

  await write(view, [
    [`accounts/${op.account}`, {
      account: op.account,
      pubKey: op.pubKey,
      role,
      active: true
    }],
    [`writers/${op.writerKey}`, { account: op.account }],
    [`bindings/${op.writerKey}`, { account: op.account, pubKey: op.pubKey, bindingSig: op.bindingSig }],
    [`txids/${op.txId}`, { status: 'accepted', type: 'ADD_MEMBER' }],
    [`opids/${op.opId}`, { status: 'accepted', type: 'ADD_MEMBER' }],
    [`transactions/${op.txId}`, {
      status: 'accepted', type: 'ADD_MEMBER', account: op.account,
      role, writerKey: op.writerKey, signer: ctx.signer,
      ts: op.ts !== undefined ? op.ts : null
    }]
  ])

  if (host && typeof host.addWriter === 'function') {
    await host.addWriter(Buffer.from(op.writerKey, 'hex'), { indexer: true })
  }

  return { status: 'accepted', type: 'ADD_MEMBER', account: op.account }
}

async function applyAddWriter (view, op, ctx, host) {
  // The issuer or any existing active writer may add/re-key a writer for an
  // existing account. The binding signature proves control of the account.
  if (!ctx.signer) return reject(view, op.txId, REJECTIONS.NOT_ISSUER, op)
  if (!isHexKey(op.writerKey)) return reject(view, op.txId, REJECTIONS.BAD_WRITER_KEY, op)
  if (typeof op.account !== 'string' || typeof op.pubKey !== 'string') {
    return reject(view, op.txId, REJECTIONS.MISSING_BINDING, op)
  }
  if (floIDFor(op.pubKey) !== op.account) {
    return reject(view, op.txId, REJECTIONS.BAD_BINDING, op)
  }

  const account = await read(view, `accounts/${op.account}`)
  if (!account) return reject(view, op.txId, REJECTIONS.UNKNOWN_ACCOUNT, op)
  if (account.pubKey !== op.pubKey) return reject(view, op.txId, REJECTIONS.BAD_BINDING, op)
  const known = await read(view, `writers/${op.writerKey}`)
  if (known && known.account !== op.account) return reject(view, op.txId, REJECTIONS.BAD_BINDING, op)
  if (typeof op.bindingSig !== 'string' ||
    !verifyBinding(ctx.ledgerKey, op.account, op.pubKey, op.writerKey, op.bindingSig)) {
    return reject(view, op.txId, REJECTIONS.BAD_BINDING, op)
  }

  await write(view, [
    [`writers/${op.writerKey}`, { account: op.account }],
    [`bindings/${op.writerKey}`, { account: op.account, pubKey: op.pubKey, bindingSig: op.bindingSig }],
    [`txids/${op.txId}`, { status: 'accepted', type: 'ADD_WRITER' }],
    [`opids/${op.opId}`, { status: 'accepted', type: 'ADD_WRITER' }],
    [`transactions/${op.txId}`, {
      status: 'accepted', type: 'ADD_WRITER', writerKey: op.writerKey,
      account: op.account, signer: ctx.signer,
      ts: op.ts !== undefined ? op.ts : null
    }]
  ])

  if (host && typeof host.addWriter === 'function') {
    await host.addWriter(Buffer.from(op.writerKey, 'hex'), { indexer: true })
  }

  return { status: 'accepted', type: 'ADD_WRITER', writerKey: op.writerKey }
}

async function applySetRole (view, op, ctx) {
  // Only the issuer can promote a member to allocator or demote one back.
  if (ctx.signer !== ctx.issuerAccount) return reject(view, op.txId, REJECTIONS.NOT_ISSUER, op)
  if (op.role !== 'holder' && op.role !== 'allocator') {
    return reject(view, op.txId, REJECTIONS.BAD_ROLE, op)
  }
  if (typeof op.account !== 'string' || !op.account) {
    return reject(view, op.txId, REJECTIONS.UNKNOWN_ACCOUNT, op)
  }
  const account = await read(view, `accounts/${op.account}`)
  if (!account) return reject(view, op.txId, REJECTIONS.UNKNOWN_ACCOUNT, op)
  if (account.role === 'issuer') return reject(view, op.txId, REJECTIONS.BAD_ROLE, op)
  if (!account.active) return reject(view, op.txId, REJECTIONS.INACTIVE_ACCOUNT, op)

  await write(view, [
    [`accounts/${op.account}`, {
      ...account,
      role: op.role
    }],
    [`txids/${op.txId}`, { status: 'accepted', type: 'SET_ROLE' }],
    [`opids/${op.opId}`, { status: 'accepted', type: 'SET_ROLE' }],
    [`transactions/${op.txId}`, {
      status: 'accepted', type: 'SET_ROLE', account: op.account, role: op.role,
      signer: ctx.signer, ts: op.ts !== undefined ? op.ts : null
    }]
  ])

  return { status: 'accepted', type: 'SET_ROLE', account: op.account, role: op.role }
}

/**
 * Bind an app to a database engine.
 * @param {object} app { name, init(op, ctx), apply(view, op, ctx) }
 */
function createDatabase (app) {
  if (!app || typeof app.name !== 'string' || typeof app.apply !== 'function') {
    throw new Error('Invalid app: expected { name, init, apply }')
  }

  async function applyOperation (view, op, writerKeyHex, host = null, ledgerKeyHex = null) {
    if (!op || typeof op !== 'object' || typeof op.type !== 'string') {
      return { status: 'rejected', code: REJECTIONS.MALFORMED }
    }
    if (!ledgerKeyHex || op.ledgerKey !== ledgerKeyHex) {
      return reject(view, typeof op.txId === 'string' ? op.txId : null, REJECTIONS.WRONG_LEDGER, null)
    }
    if (op.app !== app.name) {
      return reject(view, typeof op.txId === 'string' ? op.txId : null, REJECTIONS.UNKNOWN_APP, null)
    }

    if (op.type === 'GENESIS') return applyGenesis(view, op, app, ledgerKeyHex)

    if (op.v !== 1) return reject(view, op.txId, REJECTIONS.BAD_SCHEMA, op)
    if (typeof op.txId !== 'string' || !op.txId) return reject(view, null, REJECTIONS.BAD_SCHEMA, op)

    const expectedOpId = computeOpId(op)
    if (op.opId !== expectedOpId) return reject(view, op.txId, REJECTIONS.BAD_OPERATION_ID, null)

    if (!(await read(view, 'meta/initialized'))) {
      return reject(view, op.txId, REJECTIONS.NOT_INITIALIZED, op)
    }

    if (await read(view, `txids/${op.txId}`) || await read(view, `opids/${op.opId}`)) {
      return { status: 'rejected', code: REJECTIONS.DUPLICATE_TX }
    }

    const writer = await read(view, `writers/${writerKeyHex}`)
    if (!writer) return reject(view, op.txId, REJECTIONS.UNKNOWN_WRITER, op)

    const account = await read(view, `accounts/${writer.account}`)
    if (!account) return reject(view, op.txId, REJECTIONS.UNKNOWN_ACCOUNT, op)
    if (!account.active) return reject(view, op.txId, REJECTIONS.INACTIVE_ACCOUNT, op)

    const signer = op.signer
    if (signer !== writer.account) return reject(view, op.txId, REJECTIONS.SIGNER_MISMATCH, op)
    if (!verifyOperation(op, account.pubKey)) return reject(view, op.txId, REJECTIONS.BAD_SIGNATURE, op)

    const ctx = {
      ledgerKey: ledgerKeyHex,
      writerKey: writerKeyHex,
      signer,
      role: account.role,
      opId: op.opId,
      issuerAccount: await read(view, 'meta/issuerAccount'),
      read: (key) => read(view, key)
    }

    if (op.type === 'ADD_MEMBER') return applyAddMember(view, op, ctx, host)
    if (op.type === 'ADD_WRITER') return applyAddWriter(view, op, ctx, host)
    if (op.type === 'SET_ROLE') return applySetRole(view, op, ctx)

    let result
    try {
      result = await app.apply(view, op, ctx)
    } catch {
      return reject(view, op.txId, REJECTIONS.APP_ERROR, op)
    }

    if (!result || !result.ok) {
      return reject(view, op.txId, result && result.code ? result.code : REJECTIONS.UNSUPPORTED_TYPE, op)
    }

    const entries = Array.isArray(result.writes) ? [...result.writes] : []
    entries.push([`txids/${op.txId}`, { status: 'accepted', type: op.type }])
    entries.push([`opids/${op.opId}`, { status: 'accepted', type: op.type }])
    entries.push([`transactions/${op.txId}`, {
      status: 'accepted',
      type: op.type,
      txId: op.txId,
      opId: op.opId,
      app: app.name,
      signer,
      writerKey: writerKeyHex,
      ...(result.transaction || {})
    }])
    await write(view, entries)

    return { status: 'accepted', type: op.type, txId: op.txId, transaction: result.transaction || null }
  }

  return { app, applyOperation }
}

module.exports = { createDatabase }
