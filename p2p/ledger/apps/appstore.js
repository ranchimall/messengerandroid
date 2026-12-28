'use strict'

// App-store data app: an authorised publisher signs release records; APK bytes
// live in a Hyperdrive and can be relayed by any peer. The release record binds
// the version to the APK hash, so a relay can supply bytes but cannot alter them.

const REJECTIONS = require('../codes')
const codec = require('../codec')
const { isHexKey } = codec

const APP_ID = /^[A-Za-z0-9._-]{1,64}$/
const PATH = /^\/[A-Za-z0-9._-]{1,128}$/
const HASH = /^[0-9a-f]{64}$/i

function pad (version) {
  return String(version).padStart(20, '0')
}

function sha256 (buffer) {
  return codec.sha256(buffer)
}

async function init (op) {
  if (typeof op.appId !== 'string' || !APP_ID.test(op.appId)) {
    return { ok: false, code: REJECTIONS.INVALID_GENESIS }
  }
  if (!Array.isArray(op.publishers) || op.publishers.length === 0) {
    return { ok: false, code: REJECTIONS.INVALID_GENESIS }
  }

  const title = typeof op.title === 'string' && op.title ? op.title.slice(0, 128) : op.appId
  return {
    ok: true,
    writes: [
      ['appstore/appId', op.appId],
      ['appstore/title', title],
      ['appstore/publishers', op.publishers]
    ]
  }
}

async function release (op, ctx) {
  const publishers = await ctx.read('appstore/publishers')
  if (!Array.isArray(publishers) || !publishers.includes(ctx.signer)) {
    return { ok: false, code: REJECTIONS.NOT_PUBLISHER }
  }

  if (typeof op.version !== 'string' && typeof op.version !== 'number') {
    return { ok: false, code: REJECTIONS.BAD_VERSION }
  }
  const version = String(op.version)
  if (!/^[1-9][0-9]*$/.test(version)) return { ok: false, code: REJECTIONS.BAD_VERSION }

  const latest = await ctx.read('appstore/latest')
  if (latest && BigInt(version) <= BigInt(latest)) {
    return { ok: false, code: REJECTIONS.STALE_VERSION }
  }

  if (typeof op.apkHash !== 'string' || !HASH.test(op.apkHash)) {
    return { ok: false, code: REJECTIONS.BAD_HASH }
  }
  if (typeof op.path !== 'string' || !PATH.test(op.path)) {
    return { ok: false, code: REJECTIONS.BAD_PATH }
  }
  if (!Number.isSafeInteger(op.size) || op.size <= 0) {
    return { ok: false, code: REJECTIONS.BAD_SIZE }
  }
  if (!isHexKey(op.driveKey)) {
    return { ok: false, code: REJECTIONS.BAD_DRIVE_KEY }
  }

  const manifest = {
    appId: await ctx.read('appstore/appId'),
    version,
    path: op.path,
    apkHash: op.apkHash.toLowerCase(),
    size: op.size,
    driveKey: op.driveKey.toLowerCase(),
    signer: ctx.signer,
    notes: typeof op.notes === 'string' ? op.notes.slice(0, 512) : null,
    ts: op.ts !== undefined ? op.ts : null
  }

  return {
    ok: true,
    writes: [
      [`appstore/releases/${pad(version)}`, manifest],
      ['appstore/latest', version]
    ],
    transaction: manifest
  }
}

async function apply (view, op, ctx) {
  if (op.type === 'RELEASE') return release(op, ctx)
  return { ok: false, code: REJECTIONS.UNSUPPORTED_TYPE }
}

/** Read the newest release manifest from a database view. */
async function getLatestRelease (view) {
  const latest = await view.get('appstore/latest')
  if (!latest) return null
  const entry = await view.get(`appstore/releases/${pad(latest.value)}`)
  return entry ? entry.value : null
}

/** Download an APK from a drive and verify its signed size/hash. */
async function downloadVerified (drive, manifest, options = {}) {
  const buffer = await drive.get(manifest.path, {
    wait: true,
    timeout: options.timeout || 30000
  })
  if (!buffer) throw new Error('APK_NOT_FOUND')
  if (buffer.length !== manifest.size) throw new Error('SIZE_MISMATCH')
  if (sha256(buffer) !== manifest.apkHash) throw new Error('HASH_MISMATCH')
  return buffer
}

module.exports = {
  name: 'appstore',
  init,
  apply,
  getLatestRelease,
  downloadVerified,
  sha256
}
