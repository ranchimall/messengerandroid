'use strict'

// Tiny probe: does the phone's LocalBridge accept a WebSocket connection?
const WebSocket = require('ws')

const url = process.env.BRIDGE_URL || 'ws://127.0.0.1:18787'
const ws = new WebSocket(url)

ws.on('open', () => {
  console.log('OPEN', url)
  process.exit(0)
})

ws.on('error', (err) => {
  console.log('ERR', err.message)
  process.exit(1)
})

setTimeout(() => {
  console.log('TIMEOUT')
  process.exit(2)
}, 8000)
