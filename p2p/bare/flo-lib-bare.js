'use strict'

/**
 * Loads the app's own lib.js + floCrypto.js inside Bare.
 *
 * The scripts are browser IIFEs. They bind `GLOBAL` to the real `global` when
 * one exists, and floCrypto.js chooses module.exports when `module` exists, so
 * we run both in an explicit sandbox instead of mutating the worklet globals.
 */

const b4a = require('b4a')
const nativeCrypto = require('bare-crypto')
const src = require('./flo-src')

let cached = null

function randomFillSync(buf) {
  if (typeof nativeCrypto.randomFillSync === 'function') {
    return nativeCrypto.randomFillSync(buf)
  }

  const bytes = nativeCrypto.randomBytes(buf.length)
  for (let i = 0; i < buf.length; i++) buf[i] = bytes[i]
  return buf
}

function loadFloCrypto() {
  if (cached) return cached

  const sandbox = {
    console,
    Buffer: b4a,
    process: {
      env: (typeof Bare !== 'undefined' && Bare.env) || {},
      nextTick: (fn, ...args) => queueMicrotask(() => fn(...args)),
      browser: true,
      version: ''
    },
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    queueMicrotask,
    URL: typeof URL !== 'undefined' ? URL : undefined,
    TextEncoder: typeof TextEncoder !== 'undefined' ? TextEncoder : undefined,
    TextDecoder: typeof TextDecoder !== 'undefined' ? TextDecoder : undefined,
    navigator: {
      userAgent: 'bare',
      plugins: [],
      mimeTypes: [],
      cookieEnabled: false,
      language: 'en'
    },
    screen: {
      height: 1080,
      width: 1920,
      colorDepth: 24,
      availHeight: 1080,
      availWidth: 1920,
      pixelDepth: 24
    },
    location: 'bare',
    history: { length: 0 },
    floGlobals: {
      blockchain: 'FLO',
      application: 'messenger',
      adminID: 'FMRsefPydWznGWneLqi4ABeQAJeFvtS3aQ'
    },
    btoa: (s) => b4a.toString(b4a.from(s, 'binary'), 'base64'),
    atob: (s) => b4a.toString(b4a.from(s, 'base64'), 'binary'),
    alert: (e) => console.log('flo alert', e),
    // flocrypto.js checks `typeof module`; an explicit undefined keeps it on the
    // browser/window branch, exactly like the Node vm sandbox.
    module: undefined,
    exports: undefined,
    crypto: {
      getRandomValues: (arr) => {
        randomFillSync(arr)
        return arr
      }
    },
    require: (name) => {
      if (name === 'crypto') {
        return {
          randomBytes: nativeCrypto.randomBytes,
          randomFillSync,
          createHash: nativeCrypto.createHash
        }
      }
      return require(name)
    }
  }

  sandbox.window = sandbox
  sandbox.self = sandbox
  sandbox.globalThis = sandbox
  sandbox.global = sandbox

  function run(code) {
    const fn = new Function('sandbox', `with (sandbox) {\n${code}\n}`)
    fn(sandbox)
  }

  run(src.lib)
  run(src.floCrypto)

  cached = sandbox.floCrypto

  if (!cached || typeof cached.signData !== 'function') {
    throw new Error('floCrypto failed to load under Bare')
  }

  return cached
}

module.exports = { loadFloCrypto }
