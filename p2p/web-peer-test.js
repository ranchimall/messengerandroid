'use strict'

const WebSocket = require('ws')
const b4a = require('b4a')
const nodeCrypto = require('crypto')
const src = require('./bare/flo-src')

const KEY = {
  floID: 'FHbJoRXRRyap8HhDC7fiw63eQEjJyhByKX',
  privKey: 'R7YcNRLvHqDCPMBRVnNKihZcuQHdoroBtVU32oAD4ksisfWuWKvK',
  pubKey: '02E800E21211E49793AB32712304995FBF6F3EC08970D3043F1D4F28ED14F6CB8C'
}
const APP = 'FLmobDgxmQiE7qMtZiUmWqEKGiWYpynKrA'

const sandbox = {
  console, Buffer: b4a,
  process: { env: {}, nextTick: (fn, ...a) => queueMicrotask(() => fn(...a)), browser: true, version: '' },
  setTimeout, clearTimeout, setInterval, clearInterval, queueMicrotask,
  URL, TextEncoder, TextDecoder,
  navigator: { userAgent: 'browser', plugins: [], mimeTypes: [], cookieEnabled: false, language: 'en' },
  screen: { height: 1080, width: 1920, colorDepth: 24, availHeight: 1080, availWidth: 1920, pixelDepth: 24 },
  location: 'web', history: { length: 0 },
  floGlobals: { blockchain: 'FLO', application: 'messenger', adminID: 'FMRsefPydWznGWneLqi4ABeQAJeFvtS3aQ' },
  btoa: (s) => b4a.toString(b4a.from(s, 'binary'), 'base64'),
  atob: (s) => b4a.toString(b4a.from(s, 'base64'), 'binary'),
  alert: () => {}, module: undefined, exports: undefined,
  crypto: { getRandomValues: (arr) => { const b = nodeCrypto.randomBytes(arr.length); for (let i = 0; i < arr.length; i++) arr[i] = b[i]; return arr } },
  require: (n) => n === 'crypto' ? nodeCrypto : require(n)
}
sandbox.window = sandbox; sandbox.self = sandbox; sandbox.globalThis = sandbox; sandbox.global = sandbox
function run(code) { new Function('sandbox', `with (sandbox) {\n${code}\n}`)(sandbox) }
run(src.lib); run(src.floCrypto)
const flo = sandbox.floCrypto

const ws = new WebSocket(process.env.BRIDGE_URL || 'ws://127.0.0.1:8787')
let sent = false
let tookOver = false

ws.on('open', () => {
  console.log('[web-peer] connected')
  ws.send(JSON.stringify({ op: 'hello', floID: KEY.floID, pubKey: KEY.pubKey }))
})

ws.on('message', (raw) => {
  let msg
  try { msg = JSON.parse(raw.toString()) } catch { return }
  console.log('[web-peer] <-', msg.op, msg.message || '')

  if (msg.op === 'challenge') {
    const sessionSig = flo.signData(msg.sessionStatement, KEY.privKey)
    const sig = flo.signData(msg.statement, KEY.privKey)
    ws.send(JSON.stringify({ op: 'authorize', sessionSig, sig }))
    return
  }

  if (msg.op === 'ready') {
    console.log('[web-peer] authorized, floID=', msg.floID)
    ws.send(JSON.stringify({ op: 'join', peers: [APP] }))
    setTimeout(() => {
      if (sent) return
      sent = true
      const text = process.env.MESSAGE_TEXT || 'hello from web peer'
      const record = {
        t: 'MESSAGE',
        id: String(Date.now()),
        ts: Date.now(),
        to: APP,
        payload: text
      }
      console.log('[web-peer] sending plain first-contact MESSAGE to', APP)
      ws.send(JSON.stringify({ op: 'send', to: APP, box: { plain: record } }))
    }, 1500)
    return
  }

  if (msg.op === 'peer') {
    console.log('[web-peer] PEER', msg.floID, msg.connected ? 'connected' : 'disconnected')
  }

  if (msg.op === 'record') {
    console.log('[web-peer] RECORD from', msg.from, 'kind', msg.kind)
  }

  if (msg.op === 'error') {
    console.log('[web-peer] ERROR', msg.message)

    // The Bare bridge keeps a single session per worklet. If the phone's WebView
    // already owns it, reset it and take it over so this external test can still
    // inject a record and produce a real notification.
    if (msg.message === 'already initialised' && !tookOver) {
      tookOver = true
      console.log('[web-peer] taking over the bridge session')
      ws.send(JSON.stringify({ op: 'disconnect' }))
      setTimeout(() => {
        ws.send(JSON.stringify({ op: 'hello', floID: KEY.floID, pubKey: KEY.pubKey }))
      }, 300)
    }
  }
})

ws.on('error', (e) => console.log('[web-peer] ws error', e.message))
ws.on('close', () => console.log('[web-peer] closed'))

// Stay online long enough for the phone to discover and replicate the record.
const HOLD_MS = Number(process.env.HOLD_MS || 12000)
setTimeout(() => { console.log('[web-peer] exiting'); process.exit(0) }, HOLD_MS)
