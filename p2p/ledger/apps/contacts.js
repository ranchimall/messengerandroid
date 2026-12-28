'use strict'

// Contacts data app: a shared, per-account address book. It is deliberately a
// different shape from the ledger (no balances, no nonce) to prove the
// validation framework is reusable for arbitrary shared state.

const REJECTIONS = require('../codes')

const NAME = /^[A-Za-z0-9._-]{1,64}$/
const MAX_VALUE = 1024

async function init (op) {
  const title = typeof op.title === 'string' && op.title ? op.title.slice(0, 128) : 'Contacts'
  return { ok: true, writes: [['contacts/meta/title', title]] }
}

async function setContact (op, ctx) {
  if (typeof op.name !== 'string' || !NAME.test(op.name)) {
    return { ok: false, code: REJECTIONS.BAD_CONTACT_NAME }
  }
  if (typeof op.value !== 'string' || op.value.length === 0 || op.value.length > MAX_VALUE) {
    return { ok: false, code: REJECTIONS.BAD_CONTACT_VALUE }
  }

  const key = `contacts/${ctx.signer}/${op.name}`
  return {
    ok: true,
    writes: [[key, {
      name: op.name,
      value: op.value,
      updatedBy: ctx.signer,
      ts: op.ts !== undefined ? op.ts : null
    }]],
    transaction: { name: op.name, value: op.value }
  }
}

async function deleteContact (op, ctx) {
  if (typeof op.name !== 'string' || !NAME.test(op.name)) {
    return { ok: false, code: REJECTIONS.BAD_CONTACT_NAME }
  }
  return {
    ok: true,
    writes: [[`contacts/${ctx.signer}/${op.name}`, null]],
    transaction: { name: op.name }
  }
}

async function apply (view, op, ctx) {
  if (op.type === 'CONTACT_SET') return setContact(op, ctx)
  if (op.type === 'CONTACT_DELETE') return deleteContact(op, ctx)
  return { ok: false, code: REJECTIONS.UNSUPPORTED_TYPE }
}

module.exports = {
  name: 'contacts',
  init,
  apply
}
