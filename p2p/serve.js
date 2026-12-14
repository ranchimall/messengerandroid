'use strict';

/**
 * serve.js — serves the vendored RanchiMall Messenger build and injects the P2P
 * adapter into index.html at request time.
 *
 * Nothing on disk is modified: index.html, scripts, css and assets stay byte
 * for byte what they are, so the app can still be opened normally.
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');

function configuredAppRoot() {
  try {
    const parsed = JSON.parse(fs.readFileSync(path.join(__dirname, 'config.json'), 'utf8'));
    return typeof parsed.appRoot === 'string' ? parsed.appRoot : null;
  } catch {
    return null;
  }
}

function defaultRoot() {
  if (process.env.RM_APP_ROOT) return process.env.RM_APP_ROOT;

  const configured = configuredAppRoot();
  if (configured && fs.existsSync(path.join(configured, 'index.html'))) return configured;

  const sibling = path.join(__dirname, '..', 'app');
  if (fs.existsSync(path.join(sibling, 'index.html'))) return sibling;

  throw new Error('Could not find index.html. Set appRoot in p2p/config.json.');
}

const ROOT = defaultRoot();
const PORT = Number(process.env.RM_APP_PORT || 8090);
const HOST = process.env.RM_APP_HOST || '127.0.0.1';
const MESH_PORT = process.env.MESH_PORT || '8787';

const ADAPTER = path.join(__dirname, 'public', 'messenger-adapter.js');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.map': 'application/json; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8'
};

const ADAPTER_TAG = [
  '    <!-- RanchiMall P2P adapter (injected by p2p/serve.js) -->',
  `    <script src="/__p2p/messenger-adapter.js" data-port="${MESH_PORT}"></script>`
].join('\n');

function inject(html) {
  const i = html.lastIndexOf('</body>');
  if (i === -1) return html + '\n' + ADAPTER_TAG + '\n';
  return html.slice(0, i) + ADAPTER_TAG + '\n' + html.slice(i);
}

function safeJoin(root, requestPath) {
  const decoded = decodeURIComponent(requestPath.split('?')[0]);
  const normalized = path.normalize(decoded).replace(/^([/\\])+/, '');
  const full = path.join(root, normalized);
  return full.startsWith(path.resolve(root)) ? full : null;
}

function send(res, status, body, type) {
  res.writeHead(status, {
    'Content-Type': type || 'text/plain; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);

  // Local quit: lets the packaged launcher stop the app without needing OS
  // privileges (taskkill / WMI are often denied). Loopback only.
  if (url.pathname === '/__p2p/quit') {
    const remote = req.socket.remoteAddress || '';
    const isLoopback = remote === '127.0.0.1' || remote === '::1' || remote === '::ffff:127.0.0.1';

    if (!isLoopback) return send(res, 403, 'loopback only');

    send(res, 200, 'stopping');
    setTimeout(() => process.exit(0), 50);
    return;
  }

  if (url.pathname === '/__p2p/messenger-adapter.js') {
    return fs.readFile(ADAPTER, (err, data) => {
      if (err) return send(res, 500, 'adapter missing');
      send(res, 200, data, MIME['.js']);
    });
  }

  if (url.pathname === '/__p2p/status') {
    return send(res, 200, JSON.stringify({ app: ROOT, meshPort: MESH_PORT }), MIME['.json']);
  }

  const file = safeJoin(ROOT, url.pathname === '/' ? 'index.html' : url.pathname);
  if (!file) return send(res, 403, 'forbidden');

  fs.readFile(file, (err, data) => {
    if (err) {
      return fs.readFile(path.join(ROOT, 'index.html'), (err2, html) => {
        if (err2) return send(res, 404, 'not found');
        send(res, 200, inject(html.toString('utf8')), MIME['.html']);
      });
    }

    if (file.endsWith('index.html')) {
      return send(res, 200, inject(data.toString('utf8')), MIME['.html']);
    }

    send(res, 200, data, MIME[path.extname(file).toLowerCase()] || 'application/octet-stream');
  });
});

server.listen(PORT, HOST, () => {
  console.log(`[app] RanchiMall Messenger on http://${HOST}:${PORT}/?p2p=1`);
  console.log(`[app] serving ${ROOT}`);
  console.log(`[app] bridge port ${MESH_PORT}`);
});
