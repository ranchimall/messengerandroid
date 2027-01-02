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
  if (verified.has(key)) {
    const cached = verified.get(key)
    verified.delete(key)
    verified.set(key, cached)
    return cached
  }
  const result = getBackend().flo.verifySign(message, signature, publicKey)
  if (verified.size >= VERIFY_CACHE_MAX) verified.delete(verified.keys().next().value)
  verified.set(key, result)
  return result
}

function getBackend () {
  if (!backend) throw new Error('ledger codec is not configured for this runtime')
  return backend
}

const DOMAIN = 'ranchimall-ledger-v1'
const BIND_DOMAIN = 'ranchimall-ledger-bind-v1'

function canonical (value) {
  if (value === undefined) return 'null'
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return '[' + value.map((entry) => canonical(entry)).join(',') + ']'

  const keys = Object.keys(value).filter((key) => value[key] !== undefined).sort()
  return '{' + keys.map((key) => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}'
}

function bodyOf (op) {
  if (!op || typeof op !== 'object' || Array.isArray(op)) throw new Error('invalid operation')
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
  if (!op || typeof op.sig !== 'string' || !isValidSignatureHex(op.sig) || !isPubKey(publicKey)) return false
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
  if (!op || typeof op !== 'object' || Array.isArray(op)) throw new Error('invalid operation')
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
  if (typeof signature !== 'string' || !isValidSignatureHex(signature) || !isPubKey(publicKey)) return false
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

function isPubKey (value) {
  return typeof value === 'string' && /^0[23][0-9a-fA-F]{64}$/.test(value)
}

function isValidSignatureHex (value) {
  if (typeof value !== 'string' || !/^[0-9a-f]+$/i.test(value) || value.length % 2 !== 0) return false
  const bytes = []
  for (let i = 0; i < value.length; i += 2) bytes.push(parseInt(value.slice(i, i + 2), 16))
  let offset = 0
  const readLength = () => {
    if (offset >= bytes.length) return -1
    const first = bytes[offset++]
    if (first < 0x80) return first
    const count = first & 0x7f
    if (count < 1 || count > 2 || offset + count > bytes.length) return -1
    let length = 0
    for (let i = 0; i < count; i += 1) length = (length * 256) + bytes[offset++]
    return length
  }
  const readInteger = () => {
    if (offset >= bytes.length || bytes[offset++] !== 0x02) return false
    const length = readLength()
    if (length <= 0 || offset + length > bytes.length) return false
    offset += length
    return true
  }
  if (bytes.length < 8 || bytes[offset++] !== 0x30) return false
  const totalLength = readLength()
  if (totalLength < 0 || offset + totalLength !== bytes.length) return false
  if (!readInteger()) return false
  if (!readInteger()) return false
  return offset === bytes.length
}

function floIDFor (publicKey) {
  if (!isPubKey(publicKey)) return null
  try {
    const id = getBackend().flo.getFloID(publicKey)
    return typeof id === 'string' && id ? id : null
  } catch {
    return null
  }
}

function isHexKey (value) {
  return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value)
}

function isAmount (value) {
  if (typeof value !== 'string' || !/^[1-9][0-9]*$/.test(value)) return false
  return value.length <= 100
}

function isFloID (value) {
  if (typeof value !== 'string' || !value) return false
  try {
    const flo = getBackend().flo
    if (typeof flo.validateFloID === 'function') return !!flo.validateFloID(value)
    return /^F[1-9A-HJ-NP-Za-km-z]{25,45}$/.test(value)
  } catch {
    return false
  }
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
  isAmount,
  isPubKey,
  isFloID,
  isValidSignatureHex
}
