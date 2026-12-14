'use strict';

/**
 * flo-lib.js — loads RanchiMall's own floCrypto under Node.
 *
 * We reuse scripts/lib.js + scripts/floCrypto.js from the vendored app so that
 * a signature produced in the browser verifies identically here. There is no
 * second crypto implementation to keep in sync.
 *
 * The bundle runs inside an isolated vm context that mimics the browser globals
 * it expects. It must not run in this module's context: floCrypto.js branches
 * on `typeof module` and would otherwise write itself into our exports.
 *
 * No private key ever reaches this process.
 */

const fs = require('fs');
const path = require('path');
const vm = require('vm');

function configuredAppRoot() {
  try {
    const parsed = JSON.parse(fs.readFileSync(path.join(__dirname, 'config.json'), 'utf8'));
    return typeof parsed.appRoot === 'string' ? parsed.appRoot : null;
  } catch {
    return null;
  }
}

function resolveSource() {
  const candidates = [];

  if (process.env.RANCHIMALL_SRC) candidates.push(process.env.RANCHIMALL_SRC);

  const appRoot = configuredAppRoot();
  if (appRoot) candidates.push(path.join(appRoot, 'scripts'));

  candidates.push(path.join(__dirname, '..', 'app', 'scripts'));
  candidates.push(path.join(__dirname, '..', 'scripts'));

  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, 'floCrypto.js'))) return dir;
  }

  throw new Error(
    'Could not find floCrypto.js. Set appRoot in p2p/config.json ' +
    '(or RANCHIMALL_SRC) to the folder containing the app scripts.'
  );
}

const SRC = resolveSource();

let cached = null;

function createSandbox() {
  const sandbox = {
    console,
    require,
    Buffer,
    process,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    URL,
    TextEncoder,
    TextDecoder,
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    atob: (b) => Buffer.from(b, 'base64').toString('binary'),
    navigator: {
      userAgent: 'node',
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
    location: 'node',
    history: { length: 0 }
  };

  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  sandbox.floGlobals = {
    blockchain: 'FLO',
    application: 'messenger',
    adminID: 'FMRsefPydWznGWneLqi4ABeQAJeFvtS3aQ'
  };

  return vm.createContext(sandbox);
}

/** Load lib.js + floCrypto.js in an isolated context and return floCrypto. */
function loadFloCrypto() {
  if (cached) return cached;

  const context = createSandbox();

  for (const file of ['lib.js', 'floCrypto.js']) {
    const p = path.join(SRC, file);
    vm.runInContext(fs.readFileSync(p, 'utf8'), context, { filename: p });
  }

  const floCrypto = context.floCrypto;

  if (!floCrypto || typeof floCrypto.signData !== 'function') {
    throw new Error('floCrypto failed to load from ' + SRC);
  }

  cached = floCrypto;
  return cached;
}

module.exports = { loadFloCrypto, SRC };
