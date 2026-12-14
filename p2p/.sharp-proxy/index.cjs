/**
 * dsh-sharp-proxy — keep sharp out of the Electron process on Linux.
 *
 * The DSH desktop host runs the harness inside Electron ("DSH Tauri" in Node
 * mode). Electron's Linux binaries link the system GLib and leak its symbols
 * into the process, which crashes the bundled sharp/libvips on the first image
 * operation (sharp's "[SharpElectronLinux]" warning; electron#46323).
 *
 * This wrapper leaves normal Node usage untouched but, when it detects
 * Electron, forwards every sharp call to `dsh-sharp-child.cjs` running under
 * the system Node runtime. The child loads the original entry, now stored as
 * `index.real.cjs`, so the exact same sharp/libvips build is used.
 *
 * Install (done by hand, outside the project):
 *   dist/index.cjs       -> this file
 *   dist/index.real.cjs  -> the original dist/index.cjs
 *   dist/dsh-sharp-child.cjs
 *
 * Uninstall:
 *   rm dist/index.cjs && mv dist/index.real.cjs dist/index.cjs
 *   rm dist/dsh-sharp-child.cjs
 *
 * Environment:
 *   DSH_SHARP_NODE=/path/to/node     explicit Node runtime for the child
 *   DSH_SHARP_FORCE_CHILD=1          force the child even under real Node (test)
 *   DSH_SHARP_DISABLE_CHILD=1        always use the in-process sharp (revert)
 */
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');

const REAL_ENTRY = path.join(__dirname, 'index.real.cjs');
const CHILD_ENTRY = path.join(__dirname, 'dsh-sharp-child.cjs');

function useChild() {
  if (process.env.DSH_SHARP_DISABLE_CHILD === '1') return false;
  if (process.env.DSH_SHARP_FORCE_CHILD === '1') return true;
  return Boolean(process.versions && process.versions.electron);
}

if (!useChild()) {
  module.exports = require(REAL_ENTRY);
} else {
  module.exports = createProxy();
}

function createProxy() {
  let nodeBinary = null;

  function resolveNode() {
    if (nodeBinary) return nodeBinary;
    if (process.env.DSH_SHARP_NODE) return (nodeBinary = process.env.DSH_SHARP_NODE);

    const candidates = [
      '/home/void57/.local/share/mise/installs/node/latest/bin/node',
      '/usr/bin/node',
      '/usr/local/bin/node'
    ];

    for (const candidate of candidates) {
      try {
        fs.accessSync(candidate, fs.constants.X_OK);
        return (nodeBinary = candidate);
      } catch { /* try the next one */ }
    }

    return (nodeBinary = 'node');
  }

  let announced = false;
  function announce() {
    if (announced) return;
    announced = true;
    try {
      console.warn('[sharp-proxy] Electron on Linux detected; image processing runs in a Node child process');
    } catch { /* logging is best effort */ }
  }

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

  function execute(payload) {
    announce();

    return new Promise((resolve, reject) => {
      let child;
      try {
        child = spawn(resolveNode(), [CHILD_ENTRY], {
          stdio: ['pipe', 'pipe', 'pipe'],
          env: Object.assign({}, process.env, { DSH_SHARP_CHILD: '1' })
        });
      } catch (error) {
        return reject(new Error(`sharp child could not be started: ${error.message}`));
      }

      let stdout = '';
      let stderr = '';

      child.stdout.setEncoding('utf8');
      child.stderr.setEncoding('utf8');
      child.stdout.on('data', (chunk) => { stdout += chunk; });
      child.stderr.on('data', (chunk) => { stderr += chunk; });
      child.on('error', (error) => reject(new Error(`sharp child could not be started: ${error.message}`)));
      child.on('close', (code) => {
        if (code !== 0) {
          reject(new Error(`sharp child exited ${code}${stderr ? `: ${stderr.trim()}` : ''}`));
          return;
        }
        try {
          resolve(decode(JSON.parse(stdout)));
        } catch (error) {
          reject(new Error(`sharp child returned invalid output: ${error.message}`));
        }
      });

      child.stdin.end(encode(payload));
    });
  }

  function run(input, options, operations, terminal, terminalArgs) {
    return execute({ input, options, operations, terminal, terminalArgs });
  }

  class SharpBuilder {
    constructor(input, options, operations) {
      this._input = input;
      this._options = options;
      this._operations = operations;
    }

    _next(name, args) {
      return makeBuilder(this._input, this._options, this._operations.concat([[name, args]]));
    }

    clone() {
      return makeBuilder(this._input, this._options, this._operations);
    }

    metadata() {
      return run(this._input, this._options, this._operations, 'metadata', []);
    }

    toBuffer(options) {
      return run(this._input, this._options, this._operations, 'toBuffer', options === undefined ? [] : [options]);
    }

    toFile() {
      return Promise.reject(new Error('sharp proxy: toFile() is not supported'));
    }
  }

  function makeBuilder(input, options, operations) {
    const target = new SharpBuilder(input, options, operations);
    return new Proxy(target, {
      get(object, property, receiver) {
        if (property in object) return Reflect.get(object, property, receiver);
        if (typeof property !== 'string') return undefined;
        return (...args) => object._next(property, args);
      }
    });
  }

  const factory = function sharp(input, options) {
    const encodedInput = input === undefined || input === null
      ? undefined
      : Buffer.from(input).toString('base64');
    return makeBuilder(encodedInput, options, []);
  };

  // Minimal static surface; the attachment pipeline does not use these.
  factory.cache = () => {};
  factory.concurrency = () => 1;
  factory.simd = () => false;
  factory.versions = {};
  factory.format = {};
  factory.queue = { size: 0 };

  return factory;
}
