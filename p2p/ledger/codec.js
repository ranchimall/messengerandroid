'use strict'

// Canonical operation encoding, domain-separated FLO signatures, derived
// operation IDs and writer/account binding statements.

// The crypto/FLO backend is injected by the runtime entry point so the same
// ledger code runs under Node (node:crypto + flo-lib) and Bare (bare-crypto +
// flo-lib-bare).
let backend = null

function configure ({ flo, crypto }) {
  if (!flo || typeof flo.signData !== 'function') throw new Error('invalid FLO backend')
  if (!crypto || typeof crypto.createHash !== 'function') throw new Error('invalid crypto backend')
  backend = { flo, crypto }
  verified.clear()
}

// Autobase re-applies the same nodes after every reorder. A signature check is
// a pure function of its inputs, so repeat checks can reuse the first answer.
const VERIFY_CACHE_MAX = 2000
const verified = new Map()

function verifyCached (message, signature, publicKey) {
  const key = JSON.stringify([message, signature, publicKey])
  let result = verified.get(key)
  if (result === undefined) {
    result = getBackend().flo.verifySign(message, signature, publicKey)
    if (verified.size >= VERIFY_CACHE_MAX) verified.delete(verified.keys().next().value)
    verified.set(key, result)
  }
  return result
}

function getBackend () {
  if (!backend) throw new Error('ledger codec is not configured for this runtime')
  return backend
}

const DOMAIN = 'ranchimall-ledger-v1'
const BIND_DOMAIN = 'ranchimall-ledger-bind-v1'

function canonical (value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']'

  const keys = Object.keys(value).sort()
  return '{' + keys.map((key) => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}'
}

function bodyOf (op) {
  const { sig, ...body } = op
  return body
}

function signedEnvelope (body) {
  return canonical({ domain: DOMAIN, body })
}

/** Sign an operation body with the account's FLO private key (WIF). */
function signOperation (op, privateKey) {
  const body = bodyOf(op)
  return { ...body, sig: getBackend().flo.signData(signedEnvelope(body), privateKey) }
}

/** Verify an operation against the account's compressed FLO public key. */
function verifyOperation (op, publicKey) {
  if (!op || typeof op.sig !== 'string' || typeof publicKey !== 'string') return false
  try {
    return verifyCached(signedEnvelope(bodyOf(op)), op.sig, publicKey)
  } catch {
    return false
  }
}

/**
 * Content-derived operation id. Excludes the client label (txId), the id
 * itself and the signature; those cannot change the meaning of an operation.
 */
function computeOpId (op) {
  const body = bodyOf(op)
  delete body.opId
  delete body.txId
  return getBackend().crypto.createHash('sha256').update(canonical(body)).digest('hex')
}

/** Statement a holder signs to prove a writer key belongs to their account. */
function bindingStatement (ledgerKey, account, publicKey, writerKey) {
  return canonical({
    domain: BIND_DOMAIN,
    ledgerKey,
    account,
    publicKey,
    writerKey
  })
}

function signBinding (ledgerKey, account, publicKey, writerKey, privateKey) {
  return getBackend().flo.signData(bindingStatement(ledgerKey, account, publicKey, writerKey), privateKey)
}

function verifyBinding (ledgerKey, account, publicKey, writerKey, signature) {
  if (typeof signature !== 'string') return false
  try {
    return verifyCached(
      bindingStatement(ledgerKey, account, publicKey, writerKey),
      signature,
      publicKey
    )
  } catch {
    return false
  }
}

function newIdentity () {
  return getBackend().flo.generateNewID()
}

function floIDFor (publicKey) {
  return getBackend().flo.getFloID(publicKey)
}

function isHexKey (value) {
  return typeof value === 'string' && /^[0-9a-f]{64}$/i.test(value)
}

function isAmount (value) {
  return typeof value === 'string' && /^[1-9][0-9]*$/.test(value)
}

function sha256 (buffer) {
  return getBackend().crypto.createHash('sha256').update(buffer).digest('hex')
}

module.exports = {
  configure,
  sha256,
  DOMAIN,
  BIND_DOMAIN,
  canonical,
  bodyOf,
  signOperation,
  verifyOperation,
  computeOpId,
  bindingStatement,
  signBinding,
  verifyBinding,
  newIdentity,
  floIDFor,
  isHexKey,
  isAmount
}
