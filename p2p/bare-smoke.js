const path = require('bare-path')
const b4a = require('b4a')
const Corestore = require('corestore')
const Hyperswarm = require('hyperswarm')

async function main() {
  const dataDir = Bare.argv[0] || '.'
  const store = new Corestore(path.join(dataDir, 'bare-smoke'))
  const core = store.get({ name: 'smoke' })

  await core.ready()
  await core.append(b4a.from('hello from bare'))

  const swarm = new Hyperswarm()
  swarm.join(core.discoveryKey)
  await swarm.flush()

  Bare.IPC.write(
    'engine ok key=' + b4a.toString(core.key, 'hex') +
    ' length=' + core.length +
    ' storage=' + path.join(dataDir, 'bare-smoke') + '\n'
  )

  setInterval(() => {
    Bare.IPC.write('engine heartbeat length=' + core.length + '\n')
  }, 5000)
}

main().catch((err) => {
  Bare.IPC.write('engine error ' + (err && err.stack ? err.stack : String(err)) + '\n')
  Bare.exit(1)
})
