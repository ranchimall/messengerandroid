'use strict';

/**
 * Android Node entry point.
 *
 * nodejs-mobile starts this with:
 *   node main.js <filesDir>
 *
 * `__dirname` is the copied nodejs-project (contains bridge-server.js, serve.js,
 * public/, app/ and node_modules/). The writable data dir is separate so an APK
 * update can replace the project without touching mesh-data.
 */

const fs = require('fs');
const path = require('path');

const projectDir = __dirname;
const filesDir = process.argv[2] || process.env.ANDROID_FILES_DIR || projectDir;

const appRoot = path.join(projectDir, 'app');
const dataRoot = path.join(filesDir, 'mesh-data');
const tmpRoot = path.join(filesDir, 'tmp');

// Android has no usable /tmp for an app; Corestore/rocksdb and Node itself may
// consult TMPDIR. Keep temp files in app-private storage.
process.env.HOME = filesDir;
process.env.TMPDIR = tmpRoot;
process.env.TMP = tmpRoot;
process.env.TEMP = tmpRoot;

process.env.RM_APP_ROOT = appRoot;
process.env.RANCHIMALL_SRC = path.join(appRoot, 'scripts');
process.env.MESH_DATA = dataRoot;
process.env.MESH_HOST = process.env.MESH_HOST || '127.0.0.1';
process.env.RM_APP_HOST = process.env.RM_APP_HOST || '127.0.0.1';
process.env.MESH_PORT = process.env.MESH_PORT || '8787';
process.env.RM_APP_PORT = process.env.RM_APP_PORT || '8090';

if (!fs.existsSync(path.join(appRoot, 'index.html'))) {
  console.error(`[android-node] app/index.html not found under ${appRoot}`);
  process.exit(1);
}

fs.mkdirSync(dataRoot, { recursive: true });
fs.mkdirSync(tmpRoot, { recursive: true });

console.log('[android-node] starting');
console.log(`[android-node] project=${projectDir}`);
console.log(`[android-node] app=${appRoot}`);
console.log(`[android-node] data=${dataRoot}`);
console.log(`[android-node] bridge=ws://127.0.0.1:${process.env.MESH_PORT}`);
console.log(`[android-node] web=http://127.0.0.1:${process.env.RM_APP_PORT}/?p2p=1`);

require('./bridge-server');
require('./serve');

console.log('[android-node] bridge and app server started');
