/**
 * dsh-sharp-child.cjs — runs the real sharp inside a plain Node.js process.
 *
 * The DSH desktop host is an Electron runtime on Linux; Electron's GLib
 * symbols leak into the process and crash sharp/libvips when it decodes an
 * image (sharp's "[SharpElectronLinux]" warning, electron#46323). This child
 * is spawned by index.cjs with the system Node runtime, where the same sharp
 * build works.
 */
'use strict';

const sharp = require('./index.real.cjs');

function encode(value) {
  return JSON.stringify(value, (_key, item) => {
    if (item && typeof item === 'object' && item.type === 'Buffer' && Array.isArray(item.data)) {
      return { __buffer: Buffer.from(item.data).toString('base64') };
    }
    if (Buffer.isBuffer(item)) return { __buffer: item.toString('base64') };
    if (item instanceof Uint8Array) return { __bytes: Buffer.from(item).toString('base64') };
    return item;
  });
}

function decode(value) {
  if (Array.isArray(value)) return value.map(decode);
  if (value && typeof value === 'object') {
    if (typeof value.__buffer === 'string') return Buffer.from(value.__buffer, 'base64');
    if (typeof value.__bytes === 'string') return new Uint8Array(Buffer.from(value.__bytes, 'base64'));
    const out = {};
    for (const key of Object.keys(value)) out[key] = decode(value[key]);
    return out;
  }
  return value;
}

let raw = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => { raw += chunk; });
process.stdin.on('end', async () => {
  try {
    const payload = JSON.parse(raw);
    const input = payload.input ? Buffer.from(payload.input, 'base64') : undefined;

    let image = sharp(input, decode(payload.options));
    for (const [name, args] of payload.operations || []) {
      image = image[name](...decode(args));
    }

    let result = await image[payload.terminal](...decode(payload.terminalArgs || []));
    if (result && result.data !== undefined && result.info !== undefined) {
      result = { data: result.data, info: result.info };
    }

    process.stdout.write(encode(result));
  } catch (error) {
    process.stderr.write(error && error.stack ? error.stack : String(error));
    process.exit(1);
  }
});
