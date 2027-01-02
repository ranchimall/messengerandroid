'use strict'

// Ledger data app: permissioned credits with issuer minting, holder transfers
// and revocation. The generic framework handles identity, signatures, replay,
// ordering audit and writer admission.

const { isAmount, isFloID } = require('../codec')
const REJECTIONS = require('../codes')

async function init (op) {
  if (typeof op.assetId !== 'string' || !op.assetId) {
    return { ok: false, code: REJECTIONS.INVALID_GENESIS }
  }
  if (!isAmount(op.cap)) {
    return { ok: false, code: REJECTIONS.INVALID_GENES }
  }
  if (op.decimals !== undefined) {
    if (typeof op.decimals !== 'number' || !Number.isInteger(op.decimals) || op.decimals < 0 || op.decimals > 18) {
      return { ok: false, code: REJECTIONS.INVALID_GENES }
    }
  }
  const decimals = op.decimals === undefined ? 0 : op.decimals
  return {
    ok: true,
    writes: [
      ['meta/assetId', op.assetId],
      ['meta/cap', op.cap],
      ['meta/decimals', String(decimals)]
    ]
  }
}

async function issue (op, ctx, assetId, cap) {
  if (op.assetId !== assetId) return { ok: false, code: REJECTIONS.UNKNOWN_ASSET }
  if (ctx.role !== 'issuer' && ctx.role !== 'allocator') return { ok: false, code: REJECTIONS.NOT_ISSUER }
  if (!isAmount(op.amount)) return { ok: false, code: REJECTIONS.BAD_AMOUNT }
  if (typeof op.to !== 'string' || !isFloID(op.to)) return { ok: false, code: REJECTIONS.UNKNOWN_ACCOUNT }

  const recipient = await ctx.read(`accounts/${op.to}`)
  if (!recipient) return { ok: false, code: REJECTIONS.UNKNOWN_ACCOUNT }
  if (!recipient.active) return { ok: false, code: REJECTIONS.INACTIVE_ACCOUNT }

  const amount = BigInt(op.amount)
  const supply = BigInt(await ctx.read(`supply/${op.assetId}`) || '0')
  if (supply + amount > BigInt(cap)) return { ok: false, code: REJECTIONS.SUPPLY_CAP }

  const balance = BigInt(await ctx.read(`balances/${op.assetId}/${op.to}`) || '0')

  return {
    ok: true,
    writes: [
      [`balances/${op.assetId}/${op.to}`, (balance + amount).toString()],
      [`supply/${op.assetId}`, (supply + amount).toString()]
    ],
    transaction: {
      assetId: op.assetId,
      to: op.to,
      amount: op.amount,
      ts: op.ts !== undefined ? op.ts : null
    }
  }
}

async function transfer (op, ctx, assetId) {
  if (op.assetId !== assetId) return { ok: false, code: REJECTIONS.UNKNOWN_ASSET }
  if (op.from !== ctx.signer) return { ok: false, code: REJECTIONS.SIGNER_MISMATCH }
  if (op.from === op.to) return { ok: false, code: REJECTIONS.SELF_TRANSFER }
  if (typeof op.to !== 'string' || !isFloID(op.to)) return { ok: false, code: REJECTIONS.UNKNOWN_ACCOUNT }
  if (!isAmount(op.amount)) return { ok: false, code: REJECTIONS.BAD_AMOUNT }

  // Any valid FLO ID can receive credits, even before it is a registered holder.
  // Membership/writer access is resolved separately so recipients can see and
  // later spend a balance without an approval step. Revoked accounts cannot receive.
  const recipient = await ctx.read(`accounts/${op.to}`)
  if (recipient && !recipient.active) return { ok: false, code: REJECTIONS.INACTIVE_ACCOUNT }

  const expectedNonce = Number(await ctx.read(`nonces/${op.from}`) || 0)
  if (typeof op.nonce !== 'number' || !Number.isInteger(op.nonce) || op.nonce !== expectedNonce) {
    return { ok: false, code: REJECTIONS.BAD_NONCE }
  }

  const amount = BigInt(op.amount)
  const fromBalance = BigInt(await ctx.read(`balances/${op.assetId}/${op.from}`) || '0')
  if (fromBalance < amount) return { ok: false, code: REJECTIONS.INSUFFICIENT_BALANCE }

  const toBalance = BigInt(await ctx.read(`balances/${op.assetId}/${op.to}`) || '0')

  return {
    ok: true,
    writes: [
      [`balances/${op.assetId}/${op.from}`, (fromBalance - amount).toString()],
      [`balances/${op.assetId}/${op.to}`, (toBalance + amount).toString()],
      [`nonces/${op.from}`, String(expectedNonce + 1)]
    ],
    transaction: {
      assetId: op.assetId,
      from: op.from,
      to: op.to,
      amount: op.amount,
      nonce: op.nonce
    }
  }
}

async function revoke (op, ctx) {
  if (ctx.signer !== ctx.issuerAccount) return { ok: false, code: REJECTIONS.NOT_ISSUER }
  if (typeof op.account !== 'string' || !op.account) return { ok: false, code: REJECTIONS.UNKNOWN_ACCOUNT }
  const target = await ctx.read(`accounts/${op.account}`)
  if (!target) return { ok: false, code: REJECTIONS.UNKNOWN_ACCOUNT }
  if (!target.active) return { ok: false, code: REJECTIONS.ACCOUNT_REVOKED }
  if (op.account === ctx.signer) return { ok: false, code: REJECTIONS.SELF_REVOKE }

  return {
    ok: true,
    writes: [
      [`accounts/${op.account}`, { ...target, active: false }]
    ],
    transaction: { account: op.account }
  }
}

async function apply (view, op, ctx) {
  const assetId = await ctx.read('meta/assetId')
  const cap = await ctx.read('meta/cap')
  if (!assetId) return { ok: false, code: REJECTIONS.NOT_INITIALIZED }

  if (op.type === 'ISSUE') return issue(op, ctx, assetId, cap)
  if (op.type === 'TRANSFER') return transfer(op, ctx, assetId)
  if (op.type === 'REVOKE_MEMBER') return revoke(op, ctx)

  return { ok: false, code: REJECTIONS.UNSUPPORTED_TYPE }
}

module.exports = {
  name: 'ledger',
  init,
  apply
}
