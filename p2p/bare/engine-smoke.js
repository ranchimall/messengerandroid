'use strict'

/**
 * Bare engine smoke: real P2PEngine, real FLO identity, real binding signature,
 * Corestore/RocksDB + Hyperswarm/UDX + floCrypto under Bare.
 *
 * Bare.argv[0] is the app's filesDir (passed by BareService).
 */

function report(prefix, err) {
  try {
    Bare.IPC.write(prefix + ' ' + (err && err.stack ? err.stack : String(err)) + '\n')
  } catch (_) {}
}

Bare.on('uncaughtException', (err) => {
  report('uncaught', err)
  Bare.exit(1)
})

Bare.on('unhandledRejection', (err) => {
  report('unhandled', err)
})

try {
  Bare.IPC.write('boot ' + (Bare.version || '') + '\n')
} catch (_) {}

Bare.IPC.write('step path\n')
const path = require('bare-path')
Bare.IPC.write('step engine require\n')
const { P2PEngine } = require('./engine')
Bare.IPC.write('step flo require\n')
const { loadFloCrypto } = require('./flo-lib-bare')
Bare.IPC.write('step requires done\n')

async function main() {
  Bare.IPC.write('step load flo\n')
  const floCrypto = loadFloCrypto()
  Bare.IPC.write('step flo loaded\n')
  const identity = floCrypto.generateNewID()
  Bare.IPC.write('step id generated\n')

  Bare.IPC.write('flo ok ' + identity.floID + '\n')

  const dataDir = path.join(Bare.argv[0] || '.', 'bare-engine')
  const engine = new P2PEngine({
    floID: identity.floID,
    pubKey: identity.pubKey,
    dataDir
  })

  Bare.IPC.write('step engine start\n')
  await engine.start()
  Bare.IPC.write('step engine started\n')

  const signature = floCrypto.signData(engine.bindingStatement(), identity.privKey)
  Bare.IPC.write('step engine bind\n')
  await engine.bind(signature)
  Bare.IPC.write('step engine bound\n')

  Bare.IPC.write(
    'engine ready core=' + engine.coreKey +
    ' flo=' + identity.floID +
    ' online=' + engine.online +
    ' storage=' + dataDir + '\n'
  )

  setInterval(() => {
    Bare.IPC.write(
      'engine heartbeat online=' + engine.online +
      ' peers=' + engine.peers.size +
      ' length=' + (engine.core ? engine.core.length : -1) + '\n'
    )
  }, 5000)
}

main().catch((err) => {
  Bare.IPC.write('engine error ' + (err && err.stack ? err.stack : String(err)) + '\n')
  Bare.exit(1)
})
