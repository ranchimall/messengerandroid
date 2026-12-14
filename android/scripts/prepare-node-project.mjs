#!/usr/bin/env node

/**
 * Stage the Android Node project.
 *
 * Copies the existing p2p runtime and the browser app into the Android assets
 * directory, pruning native prebuilds that Android does not use. Every native
 * dependency ship android-arm64/android-x64 `.node` and `.bare` prebuilds, so no
 * native compilation is done here.
 *
 *   node android/scripts/prepare-node-project.mjs
 *   node android/scripts/prepare-node-project.mjs --out /tmp/stage --keep-all-prebuilds
 *
 * `--keep-all-prebuilds` is for local smoke tests (Linux) and is NOT what you
 * want in the APK.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const androidDir = path.resolve(scriptDir, '..');
const repoRoot = path.resolve(androidDir, '..');
const p2pDir = path.join(repoRoot, 'p2p');
const appDir = path.join(repoRoot, 'app');
const sourceNodeProject = path.join(androidDir, 'nodejs-project');

const args = process.argv.slice(2);
const keepAllPrebuilds = args.includes('--keep-all-prebuilds');
const outIndex = args.indexOf('--out');
const outDir = outIndex !== -1 && args[outIndex + 1]
  ? path.resolve(args[outIndex + 1])
  : path.join(androidDir, 'app', 'src', 'main', 'assets', 'nodejs-project');

const P2P_FILES = [
  'engine.js',
  'identity.js',
  'flo-lib.js',
  'bridge-server.js',
  'serve.js',
  'package.json',
  'config.json'
];

function copyFile(name) {
  const src = path.join(p2pDir, name);
  if (!fs.existsSync(src)) throw new Error(`missing ${src}`);
  fs.cpSync(src, path.join(outDir, name));
}

function keepNativePrebuild(src) {
  if (keepAllPrebuilds) return true;

  const rel = path.relative(path.join(p2pDir, 'node_modules'), src);
  const parts = rel.split(path.sep);
  const i = parts.indexOf('prebuilds');

  // prebuilds/<platform>/...: keep only the ABIs we package.
  if (i !== -1 && parts.length > i + 1) {
    const platform = parts[i + 1];
    return platform === 'android-arm64' || platform === 'android-x64';
  }
  return true;
}

function dirSize(dir) {
  let total = 0;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) total += dirSize(full);
    else if (entry.isFile()) total += fs.statSync(full).size;
  }
  return total;
}

function mb(bytes) {
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

if (!fs.existsSync(p2pDir) || !fs.existsSync(appDir)) {
  throw new Error(`run from the peercloud checkout (missing p2p/ or app/)`);
}

console.log(`[stage] out=${outDir}`);
console.log(`[stage] prebuilds=${keepAllPrebuilds ? 'all' : 'android-arm64, android-x64 only'}`);

fs.rmSync(outDir, { recursive: true, force: true });
fs.mkdirSync(outDir, { recursive: true });

for (const name of P2P_FILES) copyFile(name);

fs.cpSync(path.join(p2pDir, 'public'), path.join(outDir, 'public'), { recursive: true });
fs.cpSync(path.join(p2pDir, 'node_modules'), path.join(outDir, 'node_modules'), {
  recursive: true,
  filter: (src) => keepNativePrebuild(src)
});
fs.cpSync(appDir, path.join(outDir, 'app'), { recursive: true });
fs.cpSync(path.join(sourceNodeProject, 'main.js'), path.join(outDir, 'main.js'));

const bytes = dirSize(outDir);
console.log(`[stage] project=${mb(bytes)}`);

if (bytes > 150 * 1024 * 1024) {
  console.warn('[stage] warning: the staged project is large; trim unused alt-chain/app assets before release');
}

console.log('[stage] done');
