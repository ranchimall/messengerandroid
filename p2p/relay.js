'use strict';

/**
 * relay.js — a storage peer.
 *
 * Holds copies of other people's logs so a recipient can fetch a message while
 * the sender is offline. It is deliberately dumb and untrusted:
 *
 *   - no FLO identity, so it cannot sign as anyone
 *   - everything it stores is a sealed box; it cannot read a message
 *   - every core it serves is signed by its owner, so it cannot forge one
 *
 * It advertises itself with an ed25519 key. Clients accept it only when that
 * key is in their allowlist (config `relays`, or MESH_RELAY_KEYS).
 *
 *   node relay.js --serve <floID>[,<floID>...]
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const Hyperswarm = require('hyperswarm');
const Corestore = require('corestore');
const Protomux = require('protomux');
const c = require('compact-encoding');
const b4a = require('b4a');

const { inboxTopic, verifyPeerClaim } = require('./identity');
const { loadFloCrypto } = require('./flo-lib');

const PROTOCOL = 'ranchimall-p2p-v1';

function argValue(name, fallback) {
  const i = process.argv.indexOf(name);
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}

class Relay {
  constructor({ dataDir, serve, log = console.log }) {
    if (!Array.isArray(serve) || serve.length === 0) {
      throw new Error('relay needs at least one FLO ID to serve');
    }

    this.dataDir = dataDir;
    this.serve = serve;
    this.log = log;

    this.floCrypto = loadFloCrypto();
    this.store = null;
    this.swarm = null;
    this.keyPair = null;

    /** topic hex -> floID */
    this.topics = new Map();
    /** floID -> { floID, pubKey, coreKey, sig } learned from a signed hello */
    this.cards = {};
    /** floID -> core being replicated from its owner */
    this.cores = new Map();
  }

  async start() {
    fs.mkdirSync(this.dataDir, { recursive: true });

    this.keyPair = this._loadKeyPair();
    this._loadCards();

    this.store = new Corestore(path.join(this.dataDir, 'corestore'));
    await this.store.ready();

    this.swarm = new Hyperswarm();
    this.swarm.on('connection', (conn, info) => this._onConnection(conn, info));
    this.swarm.on('error', (err) => this.log('swarm error:', err.message));

    for (const floID of this.serve) {
      const topic = inboxTopic(floID);
      this.topics.set(topic.toString('hex'), floID);
      await this.swarm.join(topic, { server: true, client: true }).flushed().catch(() => {});
      this.log('serving', floID);
    }

    this.log('relay key:', this.publicKeyHex);
    return this;
  }

  get publicKeyHex() {
    return b4a.toString(this.keyPair.publicKey, 'hex');
  }

  async close() {
    try { if (this.swarm) await this.swarm.destroy(); } catch { /* gone */ }
    try { if (this.store) await this.store.close(); } catch { /* gone */ }
  }

  // ── persistent identity and cards ───────────────────────────

  _loadKeyPair() {
    const file = path.join(this.dataDir, 'relay-key.json');
    const sodium = require('sodium-native');

    try {
      const saved = JSON.parse(fs.readFileSync(file, 'utf8'));
      const seed = b4a.from(saved.seed, 'hex');
      const pub = b4a.alloc(sodium.crypto_sign_PUBLICKEYBYTES);
      const sec = b4a.alloc(sodium.crypto_sign_SECRETKEYBYTES);
      sodium.crypto_sign_seed_keypair(pub, sec, seed);
      return { publicKey: pub, secretKey: sec };
    } catch {
      const seed = b4a.alloc(sodium.crypto_sign_SEEDBYTES);
      sodium.randombytes_buf(seed);
      const pub = b4a.alloc(sodium.crypto_sign_PUBLICKEYBYTES);
      const sec = b4a.alloc(sodium.crypto_sign_SECRETKEYBYTES);
      sodium.crypto_sign_seed_keypair(pub, sec, seed);

      fs.writeFileSync(file, JSON.stringify({
        seed: b4a.toString(seed, 'hex'),
        publicKey: b4a.toString(pub, 'hex')
      }));

      return { publicKey: pub, secretKey: sec };
    }
  }

  _cardsPath() { return path.join(this.dataDir, 'cards.json'); }

  _loadCards() {
    try {
      this.cards = JSON.parse(fs.readFileSync(this._cardsPath(), 'utf8'));
    } catch {
      this.cards = {};
    }
  }

  _saveCards() {
    try {
      fs.writeFileSync(this._cardsPath(), JSON.stringify(this.cards, null, 2));
    } catch { /* best effort */ }
  }

  // ── connections ─────────────────────────────────────────────

  _onConnection(conn, info) {
    const served = this._servedFor(info);
    if (!served) {
      conn.destroy();
      return;
    }

    conn.on('error', (err) => this.log('connection error:', err.message));

    const mux = Protomux.from(conn);
    const channel = mux.createChannel({ protocol: PROTOCOL });
    if (!channel) {
      conn.destroy();
      return;
    }

    // Replication is started per role below, once we know which core is
    // involved: uploading the owner's core, or serving one we already hold.

    let remote = null;

    const message = channel.addMessage({
      encoding: c.string,
      onmessage: (raw) => {
        let msg;
        try { msg = JSON.parse(raw); } catch { conn.destroy(); return; }

        if (!msg || msg.t !== 'hello' || msg.role === 'relay' || remote) return;

        // Verify the client is who it claims to be before storing anything.
        const verdict = verifyPeerClaim(this.floCrypto, msg, null);
        if (!verdict.ok) {
          this.log('rejected client:', verdict.reason);
          conn.destroy();
          return;
        }

        remote = verdict.peer;

        // Remember the signed card so other clients can verify this core later.
        if (served === remote.floID) {
          this.cards[remote.floID] = {
            floID: remote.floID,
            pubKey: remote.pubKey,
            coreKey: remote.coreKey,
            sig: msg.sig
          };
          this._saveCards();
          this._attachOwnerCore(conn, remote);
        } else if (this.cores.has(served)) {
          // A reader asking for a core we already hold.
          this.log('serving stored core to', remote.floID.slice(0, 8) + '…');
          this.store.replicate(conn);
        }

        // Tell the client what this relay is holding.
        channel.messages[0].send(JSON.stringify({
          t: 'hello',
          role: 'relay',
          relayKey: this.publicKeyHex,
          serves: served,
          card: this.cards[served] || null
        }));
      }
    });

    channel.onopen = () => {
      // Relay identifies itself first; the client answers with its own hello.
      channel.messages[0].send(JSON.stringify({
        t: 'hello',
        role: 'relay',
        relayKey: this.publicKeyHex,
        serves: served,
        card: this.cards[served] || null
      }));
    };

    channel.open();

    conn.on('close', () => {
      this.log('client disconnected', served);
    });
  }

  _servedFor(info) {
    const topics = (info && info.topics) || [];
    for (const t of topics) {
      const hex = Buffer.isBuffer(t) ? t.toString('hex') : String(t);
      if (this.topics.has(hex)) return this.topics.get(hex);
    }

    // Some hyperswarm versions don't report topics; with a single served
    // identity there is nothing to disambiguate.
    if (this.serve.length === 1) return this.serve[0];

    return null;
  }

  async _attachOwnerCore(conn, peer) {
    try {
      const core = this.store.get({
        key: Buffer.from(peer.coreKey, 'hex'),
        valueEncoding: 'json'
      });
      await core.ready();

      this.cores.set(peer.floID, core);

      // Corestore only attaches a core to a connection while that core is
      // actively pulling. A finished, idle copy would therefore never be
      // served to a reader, so keep a full-range download open forever: the
      // relay wants every record, and that also keeps it announced.
      try {
        core.download({ start: 0, end: -1 });
      } catch (err) {
        this.log('download range rejected:', err.message);
      }
      this.store.replicate(conn);

      // Keep the socket open long enough to receive the backlog.
      core.on('append', () => {
        this.log(`stored ${core.length} record(s) for ${peer.floID.slice(0, 8)}…`);
      });

      this.log('replicating', peer.floID.slice(0, 8) + '…', 'core', core.length);
    } catch (err) {
      this.log('could not attach core:', err.message);
      conn.destroy();
    }
  }
}

async function main() {
  const serveArg = argValue('--serve', process.env.MESH_RELAY_SERVE || '');
  const serve = serveArg.split(',').map((s) => s.trim()).filter(Boolean);
  const dataDir = argValue('--data', process.env.MESH_RELAY_DATA || path.join(__dirname, 'relay-data'));

  if (!serve.length) {
    console.error('Usage: node relay.js --serve <floID>[,<floID>...] [--data <dir>]');
    process.exit(1);
  }

  const relay = new Relay({ dataDir, serve });
  await relay.start();

  console.log('\nRelay running.');
  console.log('Add this key to your client config (config.json "relays"):');
  console.log('  ' + relay.publicKeyHex + '\n');

  const shutdown = async () => {
    await relay.close();
    process.exit(0);
  };

  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
}

if (require.main === module) {
  main().catch((err) => {
    console.error('relay failed:', err.message);
    process.exit(1);
  });
}

module.exports = { Relay };
