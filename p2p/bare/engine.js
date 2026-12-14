'use strict';

/**
 * engine.js â€” the reusable P2P engine behind RanchiMall Messenger.
 *
 * Responsibilities
 *   discovery   Hyperswarm topic derived from the peer's FLO ID
 *   identity    FLO ID -> public key -> Hypercore key, verified on connect
 *   transport   one authenticated Noise connection per peer
 *   storage     Hypercore append-only log per identity (Corestore)
 *   protocol    message / ack / read records, replicated through those logs
 *
 * The engine knows nothing about the UI. Every state change is an event:
 *
 *   'peer'      { floID, connected }
 *   'message'   { id, from, text, ts, pubKey }
 *   'delivered' { id, by }
 *   'read'      { id, by }
 *   'sent'      { id, to, ts, clientId }
 *   'log'       { event, ... }
 */

const EventEmitter = require('bare-events');
const crypto = require('bare-crypto');
const fs = require('bare-fs');
const path = require('bare-path');

const Hyperswarm = require('hyperswarm');
const Corestore = require('corestore');
const Protomux = require('protomux');
const c = require('compact-encoding');
const b4a = require('b4a');

const { loadFloCrypto } = require('./flo-lib-bare');
const {
  statementFor,
  sessionStatement,
  bindingStatement,
  inboxTopic,
  verifyPeerClaim,
  isHexSignature,
  isCoreKey
} = require('./identity');

const PROTOCOL = 'ranchimall-p2p-v1';
const MAX_PAYLOAD = 64 * 1024;

class P2PEngine extends EventEmitter {
  /**
   * @param {object} opts
   * @param {string} opts.floID    RanchiMall identity
   * @param {string} opts.pubKey   FLO compressed public key (hex)
   * @param {string} opts.dataDir  storage directory
   */
  constructor({ floID, pubKey, dataDir, relayKeys = null }) {
    super();

    if (!floID) throw new Error('floID is required');
    if (!pubKey) throw new Error('pubKey is required');
    if (!dataDir) throw new Error('dataDir is required');

    this.floID = floID;
    this.pubKey = pubKey;
    this.dataDir = dataDir;

    // Storage peers this client will talk to. A relay key is public; being on
    // the list only lets it hold ciphertext, never read or forge anything.
    const configured = relayKeys
      || String((Bare.env && Bare.env.MESH_RELAY_KEYS) || '').split(',').filter(Boolean);
    this.relayKeys = new Set(configured.map((k) => String(k).trim().toLowerCase()));
    this.relayPulls = new Set();

    this.floCrypto = loadFloCrypto();

    this.store = null;
    this.core = null;
    this.swarm = null;
    this.bindingSig = null;

    this.peers = new Map();
    this.joined = new Set();
    this.trust = {};
    this.seen = { messages: {}, acks: {}, reads: {} };

    this.started = false;
    this.online = false;
  }

  get coreKey() {
    return this.core ? this.core.key.toString('hex') : null;
  }

  /** The exact string a client must sign to authorise this core. */
  bindingStatement() {
    return statementFor(this.coreKey);
  }

  // â”€â”€ lifecycle â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

  async start() {
    if (this.started) return this;

    fs.mkdirSync(this.dataDir, { recursive: true });

    this.store = new Corestore(path.join(this.dataDir, 'corestore'));
    await this.store.ready();

    this.core = this.store.get({ name: 'outbox', valueEncoding: 'json' });
    await this.core.ready();

    this._loadState();
    this._loadTrust();

    this.started = true;
    this._log('ready', { coreKey: this.coreKey });
    return this;
  }

  /**
   * Authorise this node against the FLO identity and go online.
   *
   * The signature is verified even when the engine is already online: an
   * already-bound engine must not become a way for a new caller to skip proof
   * of key ownership.
   *
   * @param {string} signatureHex signature over bindingStatement()
   */
  async bind(signatureHex) {
    if (!this.started) throw new Error('start() first');

    this._assertSignature(signatureHex, this.bindingStatement());
    this.bindingSig = signatureHex;

    if (this.online) return this;

    await this._goOnline();
    return this;
  }

  /**
   * Verify the stable binding signature (FLO key authorising this core key)
   * without changing engine state. Callers that need the binding validated on
   * every session â€” not just the first â€” use this.
   */
  verifyBindingSignature(signatureHex) {
    try {
      this._assertSignature(signatureHex, this.bindingStatement());
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Verify a per-session signature (bridge sockets), which is bound to a
   * one-time nonce and therefore cannot be replayed onto another connection.
   * Has no side effects on engine state.
   */
  verifySessionSignature(signatureHex, nonce) {
    if (typeof nonce !== 'string' || !/^[0-9a-f]{32,128}$/.test(nonce)) return false;
    try {
      this._assertSignature(signatureHex, sessionStatement(this.coreKey, nonce));
      return true;
    } catch {
      return false;
    }
  }

  _assertSignature(signatureHex, statement) {
    if (!isHexSignature(signatureHex)) throw new Error('malformed signature');

    const ok = this.floCrypto.verifySign(statement, signatureHex, this.pubKey);

    if (!ok) throw new Error('signature does not match this identity');

    if (this.floCrypto.getFloID(this.pubKey) !== this.floID) {
      throw new Error('public key does not correspond to the claimed FLO ID');
    }
  }

  async _goOnline() {
    if (this.online) return;

    this.swarm = new Hyperswarm();
    this.swarm.on('connection', (conn, info) => this._onConnection(conn, info));
    this.swarm.on('error', (err) => this._log('swarm-error', { error: err.message }));

    await this.joinPeer(this.floID);

    this.online = true;
    this._log('online', { coreKey: this.coreKey });
  }

  /** Join the discovery topic of a FLO ID (self or a contact). */
  async joinPeer(floID) {
    if (!this.swarm) throw new Error('engine is not online');
    if (!floID || this.joined.has(floID)) return;

    this.joined.add(floID);

    const discovery = this.swarm.join(inboxTopic(floID), {
      server: true,
      client: true
    });

    // The lookup is not reliably live until the announce has flushed.
    try {
      await Promise.race([
        discovery.flushed(),
        new Promise((resolve) => setTimeout(resolve, 5000).unref())
      ]);
    } catch (err) {
      this._log('join-flush-failed', { floID, error: err.message });
    }
  }

  async close() {
    try {
      if (this.swarm) await this.swarm.destroy();
    } catch (e) { /* already gone */ }
    try {
      if (this.store) await this.store.close();
    } catch (e) { /* already gone */ }
    this.online = false;
  }

  // â”€â”€ messaging â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

  /**
   * Append an opaque box to the local log.
   *
   * The engine deliberately cannot read it: the box is produced by the client
   * (encrypted to the recipient's public key) and is only ever decrypted in the
   * browser, where the private key lives. `to` is used for discovery only and
   * is never written to the log.
   */
  async send(to, box, meta = {}) {
    if (!to) throw new Error('recipient required');

    const entry = this._entry('message', box);
    await this.core.append(entry);

    this._markSeen(`self:${this.core.length - 1}`);
    this.joinPeer(to).catch(() => {});

    this.emit('sent', {
      seq: this.core.length - 1,
      to,
      clientId: meta.clientId || null
    });

    return entry;
  }

  /**
   * Append an acknowledgement or read receipt. Also opaque: the client encrypts
   * it to the other party, so a third party replicating this log learns nothing.
   */
  async appendRecord(type, box, meta = {}) {
    if (!['ack', 'read'].includes(type)) throw new Error('unsupported record type');

    await this.core.append(this._entry(type, box));
    this.emit('record-sent', { type, seq: this.core.length - 1, clientId: meta.clientId || null });
    return true;
  }

  /**
   * A record is either a sealed box ({secret}) or, for the very first message
   * to a contact whose key is not known yet, an explicit {plain} envelope. The
   * engine never inspects either â€” it only checks the shape.
   */
  _entry(type, box) {
    const sealed = box && typeof box === 'object' && typeof box.secret === 'string';
    const plain = box && typeof box === 'object' && box.plain && typeof box.plain === 'object';

    if (!sealed && !plain) {
      throw new Error('record must be an encrypted box or an explicit plain envelope');
    }
    if (JSON.stringify(box).length > MAX_PAYLOAD) throw new Error('record too large');

    return { v: 2, type, box };
  }

  /** Local log, oldest first â€” used to rebuild conversation history. */
  async history(limit = 500) {
    if (!this.core) return [];

    const start = Math.max(0, this.core.length - limit);
    const out = [];

    for (let i = start; i < this.core.length; i++) {
      const entry = await this.core.get(i);
      if (entry && typeof entry === 'object') out.push(entry);
    }

    return out;
  }

  // â”€â”€ connections â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

  /** Attach a negotiated Noise stream (Hyperswarm hands us one; tests build one). */
  attachConnection(conn) {
    return this._onConnection(conn, {});
  }

  _onConnection(conn, info) {
    this._log('connection', {
      peer: info && info.publicKey
        ? info.publicKey.toString('hex').slice(0, 16)
        : ''
    });

    conn.on('error', (err) => this._log('connection-error', { error: err.message }));

    const mux = Protomux.from(conn);
    const channel = mux.createChannel({ protocol: PROTOCOL });

    if (!channel) {
      conn.destroy();
      return;
    }

    let remote = null;
    let attached = false;

    const attachPeer = async (peer, sig) => {
      if (attached) return;
      attached = true;

      try {
        const key = b4a.from(peer.coreKey, 'hex');
        if (key.length !== 32) throw new Error('core key must be 32 bytes');

        const core = this.store.get({ key: b4a.from(key), valueEncoding: 'json' });
        await core.ready();

        if (core.key.equals(this.core.key)) {
          this._log('self-connection-ignored', {});
          conn.destroy();
          return;
        }

        this.store.replicate(conn);

        this.peers.set(peer.floID, {
          core,
          index: 0,
          busy: false,
          conn,
          channel,
          floID: peer.floID,
          pubKey: peer.pubKey
        });

        this.emit('peer', {
          floID: peer.floID,
          connected: true,
          coreKey: peer.coreKey,
          // The handshake already proved this key belongs to that FLO ID, so it
          // is safe for the client to use for sealing without another lookup.
          pubKey: peer.pubKey
        });
        this._log('peer-verified', { floID: peer.floID });

        core.on('append', () => this._drain(peer.floID));
        this._drain(peer.floID);
      } catch (err) {
        this._log('attach-failed', { error: err.message });
        conn.destroy();
      }
    };

    const message = channel.addMessage({
      encoding: c.string,
      onmessage: (raw) => {
        let msg;
        try {
          msg = JSON.parse(raw);
        } catch {
          conn.destroy();
          return;
        }

        // A storage peer announces itself instead of proving a FLO identity.
        if (msg && msg.role === 'relay') {
          this._onRelay(conn, msg);
          return;
        }

        if (!msg || msg.t !== 'hello' || remote) {
          conn.destroy();
          return;
        }

        if (msg.floID === this.floID && msg.coreKey === this.coreKey) {
          conn.destroy();
          return;
        }

        const verdict = verifyPeerClaim(this.floCrypto, msg, this.trust[msg.floID]);

        if (!verdict.ok) {
          this._log('peer-rejected', { reason: verdict.reason, floID: msg.floID });
          conn.destroy();
          return;
        }

        if (!this.trust[verdict.peer.floID]) {
          this.trust[verdict.peer.floID] = verdict.peer.coreKey;
          this._saveTrust();
        }

        remote = verdict.peer;
        attachPeer(remote, msg.sig);
      }
    });

    channel.onopen = () => {
      message.send(JSON.stringify({
        t: 'hello',
        floID: this.floID,
        pubKey: this.pubKey,
        coreKey: this.coreKey,
        sig: this.bindingSig,
        nonce: b4a.toString(crypto.randomBytes(32), 'hex')
      }));
    };

    channel.open();

    conn.on('close', () => {
      if (!remote) return;

      const state = this.peers.get(remote.floID);
      if (state && state.conn === conn) {
        this.peers.delete(remote.floID);
        this.emit('peer', { floID: remote.floID, connected: false });
        this._log('peer-disconnected', { floID: remote.floID });
      }
    });
  }

  /**
   * A storage peer introduced itself.
   *
   * Two cases:
   *  - it serves *us*: replicate our own core to it, so a recipient can fetch
   *    it later while we are offline
   *  - it serves someone we know: verify the card it presents, open that core
   *    and drain it exactly like a live peer's core
   *
   * Nothing here trusts the relay: cores are signed by their owner and a card
   * is only accepted when its binding signature verifies against the FLO ID.
   */
  _onRelay(conn, msg) {
    const key = String(msg.relayKey || '').toLowerCase();

    if (!this.relayKeys.has(key)) {
      this._log('relay-rejected', { relayKey: key.slice(0, 16) });
      conn.destroy();
      return;
    }

    const serves = msg.serves;
    if (!serves || typeof serves !== 'string') {
      conn.destroy();
      return;
    }

    // The relay greets twice (once on open, once after our hello). Attaching
    // twice would create two peer states for the same core.
    if (this.peers.has(serves) || this.relayPulls.has(serves)) {
      return;
    }

    if (serves === this.floID) {
      this._log('relay-upload', {});
      this.store.replicate(conn);
      this.emit('relay', { serves, role: 'upload', connected: true });
      return;
    }

    // Someone else's core: only if we already know (or can verify) its key.
    let coreKey = this.trust[serves];
    const card = msg.card;

    if (!coreKey) {
      if (!card) {
        this._log('relay-no-card', { serves });
        conn.destroy();
        return;
      }

      let ok = false;
      try {
        ok = this.floCrypto.getFloID(card.pubKey) === serves
          && this.floCrypto.verifySign(bindingStatement(card.coreKey), card.sig, card.pubKey);
      } catch {
        ok = false;
      }

      if (!ok) {
        this._log('relay-card-invalid', { serves });
        conn.destroy();
        return;
      }

      coreKey = card.coreKey;
      this.trust[serves] = coreKey;
      this._saveTrust();
    } else if (card && card.coreKey !== coreKey) {
      this._log('relay-core-key-changed', { serves });
      conn.destroy();
      return;
    }

    (async () => {
      try {
        const core = this.store.get({
          key: b4a.from(coreKey, 'hex'),
          valueEncoding: 'json'
        });
        await core.ready();

        this.store.replicate(conn);

        this.peers.set(serves, {
          core,
          index: 0,
          busy: false,
          conn,
          floID: serves,
          pubKey: (card && card.pubKey) || null
        });

        this.relayPulls.add(serves);
        this._log('relay-pull', { serves, core: core.length });
        this.emit('relay', { serves, role: 'download', connected: true });

        core.on('append', () => this._drain(serves));
        this._drain(serves);
      } catch (err) {
        this._log('relay-attach-failed', { error: err.message });
        conn.destroy();
      }
    })();
  }

  // â”€â”€ peer log processing â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

  async _drain(floID) {
    const state = this.peers.get(floID);
    if (!state || state.busy) return;

    state.busy = true;

    try {
      while (state.index < state.core.length) {
        const index = state.index++;
        const entry = await state.core.get(index);
        if (entry && typeof entry === 'object') await this._handleEntry(floID, entry, index);
      }
    } catch (err) {
      this._log('drain-failed', { floID, error: err.message });
    } finally {
      state.busy = false;
      if (state.core && state.index < state.core.length) {
        queueMicrotask(() => this._drain(floID));
      }
    }
  }

  async _handleEntry(peerFloID, entry, index) {
    // The engine sees an opaque envelope. It forwards it untouched; only the
    // client holding the private key can tell whether it is a message, an ack,
    // or noise addressed to someone else.
    if (!entry || typeof entry !== 'object') return;
    if (!entry.box || typeof entry.box !== 'object') return;

    const { box } = entry;
    const usable = typeof box.secret === 'string' || (box.plain && typeof box.plain === 'object');
    if (!usable) return;

    const seq = `${peerFloID}:${index}`;
    if (this.seen.messages[seq]) return;

    this._markSeen(seq);

    this.emit('record', {
      from: peerFloID,
      seq: index,
      kind: entry.type,
      box,
      plaintext: !box.secret,
      pubKey: (this.peers.get(peerFloID) || {}).pubKey
    });
  }

  _markSeen(key) {
    this.seen.messages[key] = 1;
    this._saveState();
  }

  // â”€â”€ persistence â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

  _statePath() { return path.join(this.dataDir, 'seen.json'); }
  _trustPath() { return path.join(this.dataDir, 'trust.json'); }

  _loadState() {
    try {
      const parsed = JSON.parse(fs.readFileSync(this._statePath(), 'utf8'));
      this.seen = {
        messages: parsed.messages || {},
        acks: parsed.acks || {},
        reads: parsed.reads || {}
      };
    } catch {
      this.seen = { messages: {}, acks: {}, reads: {} };
    }
  }

  _saveState() {
    try {
      fs.writeFileSync(this._statePath(), JSON.stringify(this.seen));
    } catch (err) {
      this._log('state-save-failed', { error: err.message });
    }
  }

  _loadTrust() {
    try {
      this.trust = JSON.parse(fs.readFileSync(this._trustPath(), 'utf8'));
    } catch {
      this.trust = {};
    }
  }

  _saveTrust() {
    try {
      fs.writeFileSync(this._trustPath(), JSON.stringify(this.trust, null, 2));
    } catch (err) {
      this._log('trust-save-failed', { error: err.message });
    }
  }

  _log(event, fields) {
    this.emit('log', { event, ...fields });
  }
}

module.exports = { P2PEngine, PROTOCOL, isCoreKey };
