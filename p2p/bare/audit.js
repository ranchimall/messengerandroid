const REDACTED_KEYS = new Set([
  'privatekey', 'private_key', 'privkey', 'priv_key',
  'writersecret', 'writer_secret', 'secret', 'token',
  'invite', 'invitecode', 'code', 'payload', 'body',
  'password', 'pin', 'seed', 'mnemonic', 'wif'
])
const RESERVED_KEYS = new Set(['seq', 'ts', 'event'])

function cleanFields(fields) {
  if (!fields || typeof fields !== 'object') return {}
  const out = {}
  for (const key of Object.keys(fields)) {
    if (RESERVED_KEYS.has(String(key).toLowerCase())) continue
    if (REDACTED_KEYS.has(String(key).toLowerCase())) {
      out[key] = '[redacted]'
      continue
    }
    const value = fields[key]
    if (value === undefined || typeof value === 'function') continue
    if (typeof value === 'string') {
      const clean = value.replace(/[\r\n\t]+/g, ' ').trim()
      out[key] = clean.length > (key === 'stack' ? 1400 : 320) ? clean.slice(0, key === 'stack' ? 1400 : 320) + '…' : clean
    } else if (typeof value === 'number' || typeof value === 'boolean' || value === null) {
      out[key] = value
    } else if (Array.isArray(value)) {
      out[key] = value.slice(0, 30).map((item) => {
        if (typeof item === 'string') return item.replace(/[\r\n\t]+/g, ' ').trim().slice(0, 320)
        if (typeof item === 'number' || typeof item === 'boolean' || item === null) return item
        return '[object]'
      })
    } else if (typeof value === 'object') {
      out[key] = cleanFields(value)
    }
  }
  return out
}

function audit(event, fields = {}) {
  try {
    const cleaned = cleanFields(fields)
    const payload = Object.assign({ event: String(event || 'app-event').slice(0, 80) }, cleaned)
    const line = '__AUDIT__:' + JSON.stringify(payload) + '\n'
    if (typeof Bare !== 'undefined' && Bare && Bare.IPC && typeof Bare.IPC.write === 'function') {
      Bare.IPC.write(line)
    } else {
      console.log(line.trimEnd())
    }
  } catch (_) {
  }
}

function shortId(value, size = 8) {
  const raw = String(value || '')
  if (!raw) return ''
  return raw.length <= size ? raw : raw.slice(0, size) + '…'
}

function shortError(err) {
  if (!err) return ''
  if (typeof err === 'string') return err.slice(0, 320)
  const name = err.name || (err.constructor && err.constructor.name) || 'Error'
  const message = err.message || String(err)
  return (name + ': ' + message).slice(0, 320)
}

module.exports = { audit, cleanFields, shortId, shortError }
