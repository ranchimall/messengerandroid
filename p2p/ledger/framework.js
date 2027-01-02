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

function sequenceKey (seq) {
  return String(seq).padStart(20, '0')
}

async function appendTxIndex (view, entries, txRecord) {
  const seq = (Number(await read(view, 'meta/txSeq')) || 0) + 1
  const record = { ...txRecord, seq }
  entries.push(['meta/txSeq', String(seq)])
  entries.push([`txseq/${sequenceKey(seq)}`, record])
  const accounts = new Set()
  for (const field of ['from', 'to', 'account']) {
    if (typeof record[field] === 'string' && record[field]) accounts.add(record[field])
  }
  for (const account of accounts) {
    entries.push([`history/${account}/${sequenceKey(seq)}`, record])
  }
  return record
}

async function addAccountWriter (view, entries, account, writerKey) {
  const current = await read(view, `accountWriters/${account}`)
  const list = Array.isArray(current) ? current.slice() : []
  if (!list.includes(writerKey)) list.push(writerKey)
  list.sort()
  entries.push([`accountWriters/${account}`, list])
}

async function applyGenesis (view, op, app, ledgerKey) {
  if (op.ledgerKey !== ledgerKey) return { status: 'rejected', code: REJECTIONS.WRONG_LEDGER }
  if (await read(view, 'meta/initialized')) {
    return { status: 'rejected', code: REJECTIONS.ALREADY_INITIALIZED }
  }
  if (op.v !== 1) return { status: 'rejected', code: REJECTIONS.BAD_SCHEMA }
  if (typeof op.issuerAccount !== 'string' || !op.issuerAccount || op.signer !== op.issuerAccount) {
    return { status: 'rejected', code: REJECTIONS.INVALID_GENESIS }
  }
  if (!Array.isArray(op.members) || op.members.length === 0) {
    return { status: 'rejected', code: REJECTIONS.INVALID_GENESIS }
  }

  const accounts = new Map()
  const writers = new Map()
  let issuerCount = 0

  for (const member of op.members) {
    if (!member || typeof member !== 'object') return { status: 'rejected', code: REJECTIONS.INVALID_GENESIS }
    if (typeof member.account !== 'string' || !member.account ||
        !isHexKey(member.writerKey) || typeof member.pubKey !== 'string') {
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
    if (member.role === 'issuer') issuerCount += 1
    accounts.set(member.account, member)
    writers.set(member.writerKey, member.account)
  }

  if (issuerCount !== 1) return { status: 'rejected', code: REJECTIONS.INVALID_GENESIS }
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
    entries.push([`accountWriters/${member.account}`, [member.writerKey]])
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
  if (typeof op.account !== 'string' || !op.account || typeof op.pubKey !== 'string') {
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

  const entries = [
    [`accounts/${op.account}`, {
      account: op.account,
      pubKey: op.pubKey,
      role,
      active: true
    }],
    [`writers/${op.writerKey}`, { account: op.account }],
    [`bindings/${op.writerKey}`, { account: op.account, pubKey: op.pubKey, bindingSig: op.bindingSig }],
    [`txids/${op.txId}`, { status: 'accepted', type: 'ADD_MEMBER' }],
    [`opids/${op.opId}`, { status: 'accepted', type: 'ADD_MEMBER' }]
  ]
  await addAccountWriter(view, entries, op.account, op.writerKey)
  const transaction = await appendTxIndex(view, entries, {
    status: 'accepted', type: 'ADD_MEMBER', txId: op.txId, opId: op.opId,
    account: op.account, role, writerKey: op.writerKey, signer: ctx.signer,
    ts: op.ts !== undefined ? op.ts : null
  })
  entries.push([`transactions/${op.txId}`, transaction])
  if (host && typeof host.addWriter === 'function') {
    await host.addWriter(Buffer.from(op.writerKey, 'hex'), { indexer: true })
  }
  await write(view, entries)

  return { status: 'accepted', type: 'ADD_MEMBER', account: op.account }
}

async function applyAddWriter (view, op, ctx, host) {
  // The issuer or any existing active writer may add/re-key a writer for an
  // existing account. The binding signature proves control of the account.
  if (!ctx.signer) return reject(view, op.txId, REJECTIONS.NOT_ISSUER, op)
  if (!isHexKey(op.writerKey)) return reject(view, op.txId, REJECTIONS.BAD_WRITER_KEY, op)
  if (typeof op.account !== 'string' || !op.account || typeof op.pubKey !== 'string') {
    return reject(view, op.txId, REJECTIONS.MISSING_BINDING, op)
  }
  if (floIDFor(op.pubKey) !== op.account) {
    return reject(view, op.txId, REJECTIONS.BAD_BINDING, op)
  }

  const account = await read(view, `accounts/${op.account}`)
  if (!account) return reject(view, op.txId, REJECTIONS.UNKNOWN_ACCOUNT, op)
  if (!account.active) return reject(view, op.txId, REJECTIONS.INACTIVE_ACCOUNT, op)
  if (account.pubKey !== op.pubKey) return reject(view, op.txId, REJECTIONS.BAD_BINDING, op)
  const known = await read(view, `writers/${op.writerKey}`)
  if (known && known.account !== op.account) return reject(view, op.txId, REJECTIONS.BAD_BINDING, op)
  if (typeof op.bindingSig !== 'string' ||
    !verifyBinding(ctx.ledgerKey, op.account, op.pubKey, op.writerKey, op.bindingSig)) {
    return reject(view, op.txId, REJECTIONS.BAD_BINDING, op)
  }

  const entries = [
    [`writers/${op.writerKey}`, { account: op.account }],
    [`bindings/${op.writerKey}`, { account: op.account, pubKey: op.pubKey, bindingSig: op.bindingSig }],
    [`txids/${op.txId}`, { status: 'accepted', type: 'ADD_WRITER' }],
    [`opids/${op.opId}`, { status: 'accepted', type: 'ADD_WRITER' }]
  ]
  await addAccountWriter(view, entries, op.account, op.writerKey)
  const transaction = await appendTxIndex(view, entries, {
    status: 'accepted', type: 'ADD_WRITER', txId: op.txId, opId: op.opId,
    writerKey: op.writerKey, account: op.account, signer: ctx.signer,
    ts: op.ts !== undefined ? op.ts : null
  })
  entries.push([`transactions/${op.txId}`, transaction])
  if (host && typeof host.addWriter === 'function') {
    await host.addWriter(Buffer.from(op.writerKey, 'hex'), { indexer: true })
  }
  await write(view, entries)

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

  const entries = [
    [`accounts/${op.account}`, {
      ...account,
      role: op.role
    }],
    [`txids/${op.txId}`, { status: 'accepted', type: 'SET_ROLE' }],
    [`opids/${op.opId}`, { status: 'accepted', type: 'SET_ROLE' }]
  ]
  const transaction = await appendTxIndex(view, entries, {
    status: 'accepted', type: 'SET_ROLE', txId: op.txId, opId: op.opId,
    account: op.account, role: op.role,
    signer: ctx.signer, ts: op.ts !== undefined ? op.ts : null
  })
  entries.push([`transactions/${op.txId}`, transaction])
  await write(view, entries)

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
    if (!op || typeof op !== 'object' || Array.isArray(op) || typeof op.type !== 'string') {
      return { status: 'rejected', code: REJECTIONS.MALFORMED }
    }
    if (!ledgerKeyHex || op.ledgerKey !== ledgerKeyHex) {
      return { status: 'rejected', code: REJECTIONS.WRONG_LEDGER }
    }
    if (op.app !== app.name) {
      return { status: 'rejected', code: REJECTIONS.UNKNOWN_APP }
    }

    if (op.type === 'GENESIS') return applyGenesis(view, op, app, ledgerKeyHex)

    if (op.v !== 1) return { status: 'rejected', code: REJECTIONS.BAD_SCHEMA }
    if (typeof op.txId !== 'string' || !op.txId) return { status: 'rejected', code: REJECTIONS.BAD_SCHEMA }

    let expectedOpId
    try {
      expectedOpId = computeOpId(op)
    } catch {
      return { status: 'rejected', code: REJECTIONS.MALFORMED }
    }
    if (op.opId !== expectedOpId) return { status: 'rejected', code: REJECTIONS.BAD_OPERATION_ID }

    if (!(await read(view, 'meta/initialized'))) {
      return { status: 'rejected', code: REJECTIONS.NOT_INITIALIZED }
    }

    if (!isHexKey(writerKeyHex)) return { status: 'rejected', code: REJECTIONS.UNKNOWN_WRITER }
    const writer = await read(view, `writers/${writerKeyHex}`)
    if (!writer) return { status: 'rejected', code: REJECTIONS.UNKNOWN_WRITER }

    const account = await read(view, `accounts/${writer.account}`)
    if (!account) return { status: 'rejected', code: REJECTIONS.UNKNOWN_ACCOUNT }
    if (!account.active) return { status: 'rejected', code: REJECTIONS.INACTIVE_ACCOUNT }

    const signer = op.signer
    if (signer !== writer.account) return { status: 'rejected', code: REJECTIONS.SIGNER_MISMATCH }
    if (!verifyOperation(op, account.pubKey)) return { status: 'rejected', code: REJECTIONS.BAD_SIGNATURE }

    if (await read(view, `txids/${op.txId}`) || await read(view, `opids/${op.opId}`)) {
      return { status: 'rejected', code: REJECTIONS.DUPLICATE_TX }
    }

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

    const revokedWriters = []
    if (op.type === 'REVOKE_MEMBER' && typeof op.account === 'string') {
      const current = await read(view, `accountWriters/${op.account}`)
      if (Array.isArray(current)) {
        revokedWriters.push(...current)
      } else if (typeof view.createReadStream === 'function') {
        try {
          for await (const entry of view.createReadStream({ gte: 'writers/', lt: 'writers0' })) {
            if (entry.value && entry.value.account === op.account) {
              const writerKey = String(entry.key || '').split('/')[1]
              if (writerKey) revokedWriters.push(writerKey)
            }
          }
        } catch {}
      }
    }

    const entries = Array.isArray(result.writes) ? [...result.writes] : []
    entries.push([`txids/${op.txId}`, { status: 'accepted', type: op.type }])
    entries.push([`opids/${op.opId}`, { status: 'accepted', type: op.type }])
    const transaction = await appendTxIndex(view, entries, {
      status: 'accepted',
      type: op.type,
      txId: op.txId,
      opId: op.opId,
      app: app.name,
      signer,
      writerKey: writerKeyHex,
      ...(result.transaction || {})
    })
    entries.push([`transactions/${op.txId}`, transaction])
    await write(view, entries)

    if (revokedWriters.length && host && typeof host.removeWriter === 'function') {
      for (const writerKey of revokedWriters) {
        if (typeof host.removeable === 'function' && !host.removeable(Buffer.from(writerKey, 'hex'))) continue
        try { await host.removeWriter(Buffer.from(writerKey, 'hex')) } catch {}
      }
    }

    return { status: 'accepted', type: op.type, txId: op.txId, transaction: result.transaction || null }
  }

  return { app, applyOperation }
}

module.exports = { createDatabase }
