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

// Wallet-control records (join handshake) must not wait behind a peer's whole chat history. The
// main drain replays a peer's log strictly in order from 0; this lane fetches only the newest
// entries, in parallel, and delivers just the control records addressed to us.
const PRIORITY_PREFIX = '__WALLET_CTRL__:';
const PRIORITY_WINDOW = 64;
const PRIORITY_CHUNK = 16;
const PRIORITY_TIMEOUT = 20000;

// Connection liveness. A link can die without either side noticing (NAT rebind, phone sleep) and
// Hyperswarm then keeps counting it as connected, so nothing redials. Each side pings on the
// protocol channel and drops a link that has gone silent; the redial loop then re-establishes it.
const HB_INTERVAL = 5000;
const HB_TIMEOUT = 15000;
const REDIAL_MIN_GAP = 8000;
const REDIAL_WATCH_INTERVAL = 10000;
const REDIAL_TARGET_WINDOW = 10 * 60 * 1000;

class P2PEngine extends EventEmitter {
  /**
   * @param {object} opts
   * @param {string} opts.floID    RanchiMall identity
   * @param {string} opts.pubKey   FLO compressed public key (hex)
   * @param {string} opts.dataDir  storage directory
   */
  constructor({ floID, pubKey, dataDir, relayKeys = null, heartbeatInterval = HB_INTERVAL, heartbeatTimeout = HB_TIMEOUT }) {
    super();

    if (!floID) throw new Error('floID is required');
    if (!pubKey) throw new Error('pubKey is required');
    if (!dataDir) throw new Error('dataDir is required');

    this.floID = floID;
    this.pubKey = pubKey;
    this.dataDir = dataDir;
    this.hbInterval = heartbeatInterval;
    this.hbTimeout = heartbeatTimeout;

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
    this.discoveries = new Map();
    this.remoteKeys = new Map();
    this.recentTargets = new Map();
    this.lastRedial = new Map();
    this.watchdog = null;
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

  _dhtSnapshot() {
    const dht = this.swarm && this.swarm.dht;
    let nodes = null;
    let listening = null;
    let remoteAddress = null;
    try { nodes = dht && dht.nodes && typeof dht.nodes.length === 'number' ? dht.nodes.length : null; } catch {}
    try { listening = dht && dht.listening ? (typeof dht.listening.size === 'number' ? dht.listening.size : true) : null; } catch {}
    try { remoteAddress = dht && typeof dht.remoteAddress === 'function' ? dht.remoteAddress() : null; } catch {}
    return {
      dhtOnline: !!(dht && dht.online),
      dhtFirewalled: dht ? !!dht.firewalled : null,
      dhtNodes: nodes,
      dhtListening: listening,
      dhtRemoteAddress: remoteAddress,
      swarmConnections: this.swarm && this.swarm.connections && typeof this.swarm.connections.size === 'number' ? this.swarm.connections.size : null,
      swarmPeers: this.swarm && this.swarm.peers && typeof this.swarm.peers.size === 'number' ? this.swarm.peers.size : null,
      swarmExplicitPeers: this.swarm && this.swarm.explicitPeers && typeof this.swarm.explicitPeers.size === 'number' ? this.swarm.explicitPeers.size : null,
      enginePeers: this.peers.size,
      joinedTopics: this.joined.size,
      discoveries: this.discoveries.size
    };
  }

  async _goOnline() {
    if (this.online) return;

    this.swarm = new Hyperswarm();
    this.swarm.on('connection', (conn, info) => this._onConnection(conn, info));
    this.swarm.on('error', (err) => this._log('swarm-error', { error: err.message }));

    const dht = this.swarm.dht;
    if (dht) {
      this._log('dht-init', this._dhtSnapshot());
      dht.on('network-change', () => this._log('dht-network-change', this._dhtSnapshot()));
      let lastNetUpdateLog = 0;
      dht.on('network-update', () => {
        const now = Date.now();
        if (now - lastNetUpdateLog > 30000) {
          lastNetUpdateLog = now;
          this._log('dht-network-update', this._dhtSnapshot());
        }
      });
    }

    await this.joinPeer(this.floID);

    this.online = true;
    this._startWatchdog();
    this._log('online', { coreKey: this.coreKey, ...this._dhtSnapshot() });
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
    this.discoveries.set(floID, discovery);
    let topicHex = null;
    try { topicHex = inboxTopic(floID).toString('hex').slice(0, 16); } catch {}
    this._log('join-topic', { floID, self: floID === this.floID, topic: topicHex, ...this._dhtSnapshot() });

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
    if (this.watchdog) { clearInterval(this.watchdog); this.watchdog = null; }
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
    if (to !== this.floID) this.recentTargets.set(to, Date.now());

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

        if (info && info.publicKey) this.remoteKeys.set(peer.floID, info.publicKey);

        this.peers.set(peer.floID, {
          core,
          index: 0,
          busy: false,
          conn,
          channel,
          floID: peer.floID,
          pubKey: peer.pubKey,
          scanned: 0,
          scanning: false,
          rescan: false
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

        this._log('peer-core', { floID: peer.floID, length: core.length });
        core.on('append', () => {
          this._drain(peer.floID);
          this._scanPriority(peer.floID);
        });
        this._drain(peer.floID);
        this._scanPriority(peer.floID);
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

    // Second message type on the channel (the first is the hello/relay message above). Peers that
    // predate it ignore unknown types, and a link is only dropped for silence once the remote has
    // proven it speaks the heartbeat, so mixed versions keep working.
    let lastHeard = Date.now();
    let heartbeatSeen = false;
    const beat = channel.addMessage({
      encoding: c.string,
      onmessage: (m) => {
        lastHeard = Date.now();
        heartbeatSeen = true;
        if (m === 'ping') { try { beat.send('pong'); } catch (e) { /* closing */ } }
      }
    });
    const hbTimer = setInterval(() => {
      if (conn.destroyed) { clearInterval(hbTimer); return; }
      if (heartbeatSeen && Date.now() - lastHeard > this.hbTimeout) {
        this._log('heartbeat-timeout', { floID: remote ? remote.floID : '', silentMs: Date.now() - lastHeard });
        clearInterval(hbTimer);
        conn.destroy();
        return;
      }
      if (channel.opened) { try { beat.send('ping'); } catch (e) { /* closing */ } }
    }, this.hbInterval);
    if (hbTimer.unref) hbTimer.unref();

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
      clearInterval(hbTimer);
      if (!remote) return;

      const state = this.peers.get(remote.floID);
      if (state && state.conn === conn) {
        this.peers.delete(remote.floID);
        this.emit('peer', { floID: remote.floID, connected: false });
        this._log('peer-disconnected', { floID: remote.floID });
        this._redial(remote.floID, 'closed');
      }
    });
  }

  /**
   * Ask Hyperswarm to reconnect to a peer we should be talking to. Dials the peer's transport key
   * directly (explicit peer, retried by Hyperswarm) and refreshes the discovery topics so a lookup
   * does not have to wait for the next periodic refresh.
   */
  _redial(floID, reason) {
    if (!this.swarm || this.swarm.destroyed || !floID || floID === this.floID) return;
    if (this.peers.has(floID)) return;

    const now = Date.now();
    if (now - (this.lastRedial.get(floID) || 0) < REDIAL_MIN_GAP) return;
    this.lastRedial.set(floID, now);
    const key = this.remoteKeys.get(floID);
    this._log('redial', {
      floID,
      reason,
      hasRemoteKey: !!key,
      remoteKey: key ? key.toString('hex').slice(0, 16) : null,
      ...this._dhtSnapshot()
    });

    if (key) {
      try {
        this.swarm.joinPeer(key);
        this._log('redial-joinPeer', { floID, key: key.toString('hex').slice(0, 16) });
      } catch (e) {
        this._log('redial-joinPeer-failed', { floID, error: e.message });
      }
    } else {
      this._log('redial-no-key', { floID });
    }
    // A restarted or recipient-only engine may know the peer's transport key but
    // never have joined that peer's inbox topic. Refresh alone cannot discover a
    // topic that was never joined, so join it before refreshing.
    if (!this.joined.has(floID)) {
      this._log('redial-join-topic', { floID });
      this.joinPeer(floID).catch((err) => this._log('redial-join-topic-failed', { floID, error: err.message }));
    }
    for (const id of [floID, this.floID]) {
      const discovery = this.discoveries.get(id);
      if (!discovery) {
        this._log('redial-no-discovery', { floID, topic: id });
        continue;
      }
      discovery.refresh({ client: true, server: true })
        .then(() => this._log('redial-refresh-ok', { floID, topic: id, ...this._dhtSnapshot() }))
        .catch((err) => this._log('redial-refresh-failed', { floID, topic: id, error: err.message, ...this._dhtSnapshot() }));
    }
  }

  /** Periodically redial peers we have talked to (or sent to recently) that are not connected. */
  _startWatchdog() {
    if (this.watchdog) return;
    this.watchdog = setInterval(() => {
      if (!this.swarm || this.swarm.destroyed) return;
      const now = Date.now();
      const wanted = new Set(this.remoteKeys.keys());
      for (const [id, at] of [...this.recentTargets.entries()]) {
        if (now - at > REDIAL_TARGET_WINDOW) this.recentTargets.delete(id);
        else wanted.add(id);
      }
      this._log('net-status', this._dhtSnapshot());
      for (const id of wanted) this._redial(id, 'watchdog');
    }, REDIAL_WATCH_INTERVAL);
    if (this.watchdog.unref) this.watchdog.unref();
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

  _isPriority(entry) {
    const box = entry && typeof entry === 'object' ? entry.box : null;
    return !!(box && box.plain && typeof box.plain === 'object' &&
      box.plain.to === this.floID &&
      typeof box.plain.payload === 'string' &&
      box.plain.payload.startsWith(PRIORITY_PREFIX));
  }

  /**
   * Fast lane: look at the newest entries of a peer's log (newest first, fetched in parallel) and
   * deliver wallet-control records addressed to us right away. Everything else still goes through
   * _drain in order, and _handleEntry's seen-set keeps both lanes from delivering a record twice.
   */
  async _scanPriority(floID) {
    const state = this.peers.get(floID);
    if (!state || !state.core) return;
    if (state.scanning) { state.rescan = true; return; }

    state.scanning = true;
    let retryAt = null;

    try {
      do {
        state.rescan = false;
        const length = state.core.length;
        const from = Math.max(state.scanned || 0, length - PRIORITY_WINDOW, 0);
        state.scanned = length;

        const indexes = [];
        for (let i = length - 1; i >= from; i--) indexes.push(i);

        for (let k = 0; k < indexes.length; k += PRIORITY_CHUNK) {
          const chunk = indexes.slice(k, k + PRIORITY_CHUNK);
          const entries = await Promise.all(chunk.map((i) =>
            state.core.get(i, { timeout: PRIORITY_TIMEOUT }).catch(() => undefined)
          ));

          for (let j = 0; j < chunk.length; j++) {
            const entry = entries[j];
            if (entry === undefined) {
              // block not available yet: look at it again rather than losing it
              if (retryAt === null || chunk[j] < retryAt) retryAt = chunk[j];
              continue;
            }
            if (this._isPriority(entry)) await this._handleEntry(floID, entry, chunk[j]);
          }
        }
      } while (state.rescan);
    } catch (err) {
      this._log('priority-scan-failed', { floID, error: err.message });
    } finally {
      state.scanning = false;
    }

    if (retryAt !== null) {
      state.scanned = Math.min(state.scanned, retryAt);
      const timer = setTimeout(() => this._scanPriority(floID), 3000);
      if (timer && timer.unref) timer.unref();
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
    this._log('record-in', { from: peerFloID, seq: index, kind: entry.type, plain: !box.secret });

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
