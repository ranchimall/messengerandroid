/* global floCloudAPI, floDapps, floCrypto, floGlobals, rmMessenger, notify, Crypto */
/**
 * messenger-adapter.js — makes the local P2P engine the transport for
 * RanchiMall Messenger, both for direct messages and for groups.
 *
 * It replaces exactly two functions on floCloudAPI, both of which messenger.js
 * looks up at call time:
 *
 *   sendApplicationData(message, type, {receiverID, comment})
 *   requestApplicationData(type, {receiverID, callback, lowerVectorClock})
 *
 * Everything above them — rmMessenger.sendMessage(), sendGroupMessage(),
 * createGroup(), processData.direct/group(), the IndexedDB store, unread marks
 * and the render callbacks — is untouched, because the shims return the same
 * shapes the supernode transport returned.
 *
 * Direct messages (MESSAGE, and the group-control records CREATE_GROUP /
 * REVOKE_KEY) travel in the sender's own Hypercore, sealed to the recipient's
 * FLO public key. Groups additionally use a shared symmetric key (eKey) that
 * the group admin hands to members; the same encrypted records are appended to
 * each sender's own core, and members discover each other by joining the
 * group's discovery topic.
 *
 * Opt-in: without ?p2p=1 (or localStorage "ranchimall#p2p"="on") the file is
 * inert and the app behaves exactly as before.
 */
(function () {
  'use strict';

  const params = new URLSearchParams(location.search);
  const flag = params.get('p2p');
  const stored = localStorage.getItem('ranchimall#p2p');
  if (!(flag === '1' || (flag !== '0' && stored === 'on'))) {
    console.info('[p2p] adapter inactive — append ?p2p=1 to enable');
    return;
  }

  const script = document.currentScript;
  const PORT = (script && script.dataset && script.dataset.port)
    || localStorage.getItem('ranchimall#p2pPort')
    || '8787';
  const BRIDGE_URL = `ws://127.0.0.1:${PORT}`;

  // Must match p2p/identity.js BINDING_DOMAIN; used only if the bridge does not
  // send an explicit statement to sign.
  const BINDING_DOMAIN = 'ranchimall-p2p-binding-v1';

  // How long a record may wait for the P2P transport before the send fails.
  // P2P is the transport, so there is no cloud fallback.
  const SEND_QUEUE_TIMEOUT = 30000;

  // How long the engine has to acknowledge an append.
  const SEND_ACK_TIMEOUT = 15000;

  // Group records can arrive before rmMessenger has loaded its groups (engine
  // online, IndexedDB still opening). They are kept for a while and retried as
  // soon as a group key is known, instead of being lost forever: the engine
  // already marked them seen and will not emit them a second time.
  const GROUP_BUFFER_TTL = 120000;
  const GROUP_BUFFER_MAX = 512;

  // Direct-record types that must be carried peer to peer. CREATE_GROUP and
  // REVOKE_KEY are ordinary direct messages as far as the cloud was concerned;
  // they are sealed to one member, not to the group.
  const DIRECT_TYPES = new Set(['MESSAGE', 'CREATE_GROUP', 'REVOKE_KEY', 'WALLET']);

  // Group-control types. All of them are sent to the group address and are
  // encrypted with the group key by messenger.js before they reach us.
  const GROUP_TYPES = new Set(['GROUP_MSG', 'ADD_MEMBERS', 'RM_MEMBERS', 'UP_NAME', 'UP_DESCRIPTION']);

  const state = {
    ws: null,
    active: false,
    floID: null,
    coreKey: null,
    inbox: new Map(),
    queue: [],
    pendingSends: [],
    ackWaiters: new Map(),
    walletRequests: new Map(),
    // floID -> FLO public key, learned from the authenticated handshake.
    peerKeys: new Map(),
    // message id -> peer floID, so read receipts know where to go.
    msgPeers: new Map(),
    joins: new Set(),
    pendingJoins: new Set(),
    // `${from}:${seq}` of records already handed to the messenger. The host
    // can replay a record and, after an account switch, a stale engine can
    // emit the same record again; neither may become a second message.
    recordsSeen: new Set(),
    lastVc: 0,
    vcCounter: Math.floor(Math.random() * 1000),
    retry: 0,
    shimsInstalled: false,
    closing: false,
    // Encrypted group records that could not be opened yet, oldest first.
    groupBuffer: [],
    groupTimer: null,
    // Counters exposed as window.rmp2p.stats so a live session can be inspected
    // without opening devtools on internals.
    stats: {
      received: 0,
      queued: 0,
      delivered: 0,
      sends: 0,
      foreign: 0,
      unencryptable: 0,
      plaintextIn: 0,
      groupReceived: 0,
      groupDelivered: 0,
      groupBuffered: 0,
      groupDropped: 0,
      groupSends: 0,
      duplicate: 0
    }
  };

  const log = (...a) => console.info('[p2p]', ...a);
  const warn = (...a) => console.warn('[p2p]', ...a);
  const auditUi = (event, fields) => {
    try { if (window.auditLogEvent) window.auditLogEvent(event, fields || {}); } catch (_) {}
  };

  // ── vector clocks ───────────────────────────────────────────
  // messenger.js keys and orders records by vector clock. The supernode issued
  // small integers. We issue millisecond timestamps (with a small per-session
  // counter) so ordering survives restarts, stays numeric for parseInt() and
  // does not collide when many messages are produced in the same millisecond.
  // 16 digits for the next ~30 years, so string comparison in messenger.js and
  // numeric comparison agree.
  function nextVc() {
    state.vcCounter = (state.vcCounter + 1) % 1000;
    const now = Date.now() * 1000 + state.vcCounter;
    state.lastVc = now > state.lastVc ? now : state.lastVc + 1;
    return String(state.lastVc);
  }

  // ── small helpers ───────────────────────────────────────────

  function groups() {
    try {
      return (typeof rmMessenger !== 'undefined' && rmMessenger.groups) || {};
    } catch {
      return {};
    }
  }

  function isGroup(floID) {
    return typeof floID === 'string' && Object.prototype.hasOwnProperty.call(groups(), floID);
  }

  function groupKey(groupID) {
    const group = groups()[groupID];
    return group && typeof group.eKey === 'string' ? group.eKey : null;
  }

  function selfPubKey() {
    try {
      return (floDapps && floDapps.user && floDapps.user.public) || null;
    } catch {
      return null;
    }
  }

  /** The app's own AES helper (Crypto-JS, as vendored in scripts/lib.js). */
  function aes() {
    if (typeof Crypto === 'undefined' || !Crypto || !Crypto.AES) {
      throw new Error('Crypto.AES is unavailable; cannot use the group key');
    }
    return Crypto.AES;
  }

  function aesEncrypt(value, key) {
    return aes().encrypt(value, key);
  }

  function aesDecrypt(value, key) {
    return aes().decrypt(value, key);
  }

  // ── transport shims ─────────────────────────────────────────

  function installShims() {
    if (state.shimsInstalled || typeof floCloudAPI === 'undefined') return;
    state.shimsInstalled = true;

    const origSend = floCloudAPI.sendApplicationData;
    const origRequest = floCloudAPI.requestApplicationData;
    const origClose = floCloudAPI.closeRequest;

    floCloudAPI.sendApplicationData = function (message, type, options = {}) {
      const receiverID = options && options.receiverID;
      const comment = options && options.comment;

      // A group is addressed by its own FLO ID. messenger.js has already
      // encrypted the payload with the group key, so the adapter only has to
      // wrap it in an envelope and append it to our own log.
      if (receiverID && isGroup(receiverID)) {
        return p2pGroupSend(message, receiverID, type, comment);
      }

      if (type === 'MESSAGE' && receiverID) {
        // P2P is the transport for direct messages: never fall back to the
        // cloud. While the engine is still connecting the send is queued, and
        // fails loudly if P2P does not come up.
        return p2pSend(message, receiverID, type);
      }

      // Group membership handshake and key rotation are direct messages to one
      // member, not to the group address.
      if (receiverID && DIRECT_TYPES.has(type)) {
        return p2pSend(message, receiverID, type);
      }

      return origSend.apply(floCloudAPI, arguments);
    };

    floCloudAPI.requestApplicationData = function (type, options = {}) {
      const receiverID = options && options.receiverID;
      const callback = options && options.callback;
      const isDirectInbox = receiverID === state.floID;

      // Only our own direct inbox and group inboxes are served by P2P.
      // Pipeline inboxes register callbacks too, and must keep going to the
      // cloud (where they fail — pipelines are not migrated).
      if (isDirectInbox && callback instanceof Function) {
        state.inbox.set(receiverID, callback);
        flushQueue(receiverID);
        return Promise.resolve(`p2p:${receiverID}`);
      }

      if (receiverID && isGroup(receiverID) && callback instanceof Function) {
        state.inbox.set(receiverID, callback);

        // Every member joins the group's discovery topic. A group ID is just
        // another FLO address, so the existing topic derivation is reused:
        // nothing else has to know that this topic is a group.
        joinPeers([receiverID]);

        // A group key is now available: records that arrived before this point
        // can finally be opened and routed.
        drainGroupBuffer();
        flushQueue(receiverID);

        return Promise.resolve(`p2p:${receiverID}`);
      }

      return origRequest.apply(floCloudAPI, arguments);
    };

    floCloudAPI.closeRequest = function (id) {
      if (typeof id === 'string' && id.startsWith('p2p:')) {
        if (state.active) state.inbox.delete(id.slice(4));
        return Promise.resolve('P2P request closed');
      }

      return origClose.apply(floCloudAPI, arguments);
    };

    log('transport shims installed');
  }

  /**
   * Encrypt a record to a recipient's FLO public key.
   * Everything that identifies the message — recipient, sender, timestamp, id,
   * body — goes inside the box, so the log itself reveals nothing.
   */
  function seal(payload, pubKey) {
    if (!pubKey) throw new Error('no public key for recipient');
    if (typeof floCrypto === 'undefined' || typeof floCrypto.encryptData !== 'function') {
      throw new Error('floCrypto is unavailable; cannot encrypt');
    }
    return floCrypto.encryptData(JSON.stringify(payload), pubKey);
  }

  /** Try to open a box with our own key. Returns null when it is not for us. */
  function open(box) {
    if (!box || typeof box.secret !== 'string') return null;
    try {
      const json = floDapps.user.decrypt(box);
      if (typeof json !== 'string') return null;
      return JSON.parse(json);
    } catch {
      return null; // not addressed to this identity
    }
  }

  function recipientKey(floID) {
    return state.peerKeys.get(floID)
      || (floDapps && floDapps.user && floDapps.user.get_pubKey
        ? floDapps.user.get_pubKey(floID)
        : null);
  }

  /**
   * Learn a contact's public key from the authenticated handshake. The engine
   * verified pubKey -> floID before emitting the event, so this is as
   * trustworthy as the first message that used it. It also makes
   * addGroupMembers() work: that function refuses members whose key is not in
   * floGlobals.pubKeys yet.
   */
  function rememberPubKey(floID, pubKey) {
    if (!floID || typeof pubKey !== 'string') return;
    try {
      if (typeof floDapps !== 'undefined' && floDapps.storePubKey) {
        floDapps.storePubKey(floID, pubKey).catch(() => { /* already stored / bad key */ });
      }
    } catch { /* not logged in yet */ }
  }

  // ── sending ─────────────────────────────────────────────────

  /**
   * Run a send once the bridge is ready. There is deliberately no cloud
   * fallback: if the engine is gone the send fails instead of silently
   * disappearing.
   */
  function sendWhenReady(run) {
    return new Promise((resolve, reject) => {
      const ws = state.ws;

      if (ws && ws.readyState === WebSocket.OPEN && state.active) {
        return run(resolve, reject);
      }

      // No socket at all, or one that is already gone: fail immediately so the
      // composer can show the error instead of hanging for the full timeout.
      if (!ws || ws.readyState === WebSocket.CLOSING || ws.readyState === WebSocket.CLOSED) {
        return reject('P2P transport is not connected');
      }

      // Connecting, or open but still completing the handshake: queue briefly.
      const queued = {
        run,
        resolve,
        reject,
        timer: setTimeout(() => {
          state.pendingSends = state.pendingSends.filter((q) => q !== queued);
          reject('P2P transport is not connected');
        }, SEND_QUEUE_TIMEOUT)
      };

      state.pendingSends.push(queued);
      log('queued a message until the P2P transport is up');
    });
  }

  function p2pSend(message, receiverID, type) {
    return sendWhenReady((resolve, reject) => writeDirect(message, receiverID, type, resolve, reject));
  }

  function writeDirect(message, receiverID, type, resolve, reject) {
    state.stats.sends++;
    const vc = nextVc();
    const time = Date.now();

    const pubKey = recipientKey(receiverID);
    const record = { t: type, id: vc, ts: time, to: receiverID, payload: message };

    let box;

    if (pubKey) {
      try {
        box = seal(record, pubKey);
      } catch (err) {
        return reject((err && err.message) || err);
      }
    } else {
      // First contact: the recipient's key is unknown until they reply or the
      // handshake completes. The app already warns "conversation is not
      // encrypted until receiver replies", so the first message goes out in an
      // explicit plain envelope rather than being blocked.
      //
      // This is a real exposure: the envelope sits in a log that any peer who
      // knows your FLO ID can replicate. It is the same trade the cloud path
      // made, but here it is visible in the log itself.
      state.stats.unencryptable++;
      warn('no public key for', receiverID, '- sending the first message unencrypted');
      box = { plain: record };
    }

    // Wait for the engine to acknowledge the append. Resolving on the socket
    // write alone would hide engine-side failures from the composer.
    const waiter = {
      resolve,
      reject,
      time,
      vc,
      receiverID,
      type,
      message,
      // A record addressed to ourselves (REVOKE_KEY includes the admin) used
      // to come back through the supernode inbox. The engine marks self
      // appends as seen and never emits them, so echo it here.
      echoSelf: receiverID === state.floID,
      timer: setTimeout(() => {
        state.ackWaiters.delete(vc);
        reject('P2P engine did not acknowledge the message');
      }, SEND_ACK_TIMEOUT)
    };

    state.ackWaiters.set(vc, waiter);

    try {
      state.ws.send(JSON.stringify({
        op: 'send',
        to: receiverID,
        box,
        clientId: vc
      }));
    } catch (err) {
      clearTimeout(waiter.timer);
      state.ackWaiters.delete(vc);
      return reject((err && err.message) || err);
    }
  }

  /**
   * A group send. The payload is already encrypted with the group key by
   * messenger.js. We wrap it (with its type and comment) in an envelope that is
   * encrypted again with the same key, so a peer that replicates our log
   * learns only "one group record of this size at this time" — not which group,
   * not who sent it, not what type it is.
   */
  function p2pGroupSend(message, groupID, type, comment) {
    const group = groups()[groupID];

    // A removed member keeps the group record locally (for history) but must
    // never write another record into it. messenger.js blocks this too; the
    // adapter is the last line of defence.
    if (group && group.disabled) {
      return Promise.reject('You are no longer a member of this group');
    }

    const key = groupKey(groupID);

    if (!key) {
      return Promise.reject('group key is not available; the group is not loaded yet');
    }

    if (!GROUP_TYPES.has(type)) {
      return Promise.reject(`unsupported group record type: ${type}`);
    }

    return sendWhenReady((resolve, reject) => writeGroup(message, groupID, type, comment, key, resolve, reject));
  }

  function writeGroup(message, groupID, type, comment, key, resolve, reject) {
    state.stats.sends++;
    state.stats.groupSends++;

    const vc = nextVc();
    const time = Date.now();
    const inner = { v: 1, t: 'group', gid: groupID, kind: type, id: vc, ts: time };

    if (message !== undefined) inner.message = message;
    if (comment !== undefined) inner.comment = comment;

    let box;
    try {
      box = { plain: { g: aesEncrypt(JSON.stringify(inner), key) } };
    } catch (err) {
      return reject((err && err.message) || err);
    }

    const waiter = {
      resolve,
      reject,
      time,
      vc,
      groupID,
      kind: type,
      message,
      comment,
      timer: setTimeout(() => {
        state.ackWaiters.delete(vc);
        reject('P2P engine did not acknowledge the message');
      }, SEND_ACK_TIMEOUT)
    };

    state.ackWaiters.set(vc, waiter);

    try {
      state.ws.send(JSON.stringify({
        op: 'send',
        to: groupID,
        box,
        clientId: vc
      }));
    } catch (err) {
      clearTimeout(waiter.timer);
      state.ackWaiters.delete(vc);
      return reject((err && err.message) || err);
    }
  }

  function flushPendingSends() {
    if (!state.pendingSends.length) return;

    const pending = state.pendingSends;
    state.pendingSends = [];

    for (const item of pending) {
      clearTimeout(item.timer);
      item.run(item.resolve, item.reject);
    }
  }

  // ── inbound delivery ────────────────────────────────────────

  /**
   * Route only to the callback registered for this exact receiver address.
   * Guessing a "first" callback would hand a conversation's messages to an
   * unrelated inbox.
   */
  function flushQueue(receiverID) {
    if (!state.queue.length) return;

    const callback = state.inbox.get(receiverID);
    if (!callback) return;

    const remaining = [];

    for (const item of state.queue) {
      if (item.receiverID !== receiverID) {
        remaining.push(item);
        continue;
      }
      // Group records are already in the shape processData.group() expects.
      if (item.group) deliverGroup(callback, item.record, item.live);
      else deliverDirect(callback, item.item);
    }

    state.queue = remaining;
  }

  function deliverDirect(callback, msg) {
    if (typeof msg.payload === 'string' && msg.payload.startsWith('__WALLET_CTRL__:')) {
      return
    }
    const vc = nextVc();
    state.stats.delivered++;

    // Exactly the record the supernode used to hand to processData.direct().
    const record = {
      senderID: msg.from,
      receiverID: state.floID,
      pubKey: msg.pubKey || undefined,
      time: msg.ts || Date.now(),
      message: msg.payload,
      type: msg.kind,
      vectorClock: vc
    };

    try {
      callback({ [vc]: record }, null);
    } catch (err) {
      warn('delivery handler failed:', (err && err.message) || err);
      return;
    }

  }

  /**
   * Give the Bare bridge the account key (memory only) for host-side
   * decryption. It never logs or persists it; it is cleared on disconnect.
   */
  async function registerKey() {
    try {
      let priv = floDapps && floDapps.user ? floDapps.user.private : null;
      if (priv && typeof priv.then === 'function') priv = await priv;
      if (typeof priv !== 'string' || !priv) return;
      if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return;
      state.ws.send(JSON.stringify({ op: 'registerKey', privateKey: priv }));
    } catch (err) {
      warn('could not register decryption key:', (err && err.message) || err);
    }
  }

  /**
   * Hand the group keys to the Bare bridge so it can open group envelopes and
   * notify while the page is not running. Keys are memory-only in the worklet;
   * the host mirrors them encrypted for restarts.
   */
  function registerGroups() {
    try {
      if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return;
      const all = groups();
      const keys = {};
      for (const gid of Object.keys(all || {})) {
        const g = all[gid];
        if (g && typeof g.eKey === 'string' && g.eKey) keys[gid] = g.eKey;
      }
      state.ws.send(JSON.stringify({ op: 'registerGroups', groups: keys }));
    } catch (err) {
      warn('could not register group keys:', (err && err.message) || err);
    }
  }

  function notifyHost(from) {
    if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return;
    try {
      state.ws.send(JSON.stringify({ op: 'notify', from }));
    } catch (err) {
      warn('could not request notification:', (err && err.message) || err);
    }
  }

  /** Deliver a direct record, or hold it until the inbox is registered. */
  function routeDirectItem(item) {
    const callback = state.inbox.get(state.floID);
    if (!callback) {
      state.queue.push({ receiverID: state.floID, item });
      state.stats.queued++;
      return;
    }
    deliverDirect(callback, item);
  }

  /**
   * A self-echo stands in for a record that travelled through the engine, so it
   * must look like one: JSON round-tripping gives processData.direct() the same
   * plain object it would get from a socket frame, instead of the live object
   * sendRaw() built.
   */
  function wirePayload(value) {
    if (value === undefined) return undefined;
    return JSON.parse(JSON.stringify(value));
  }

  /**
   * Hand one group record to messenger.js. The sender's vector clock is reused
   * (instead of a local one) so every member — and every tab — stores the
   * record under the same key and two members cannot both claim the same
   * `${groupID}|${vc}` slot for different messages.
   */
  function deliverGroup(callback, record, live = false) {
    state.stats.groupDelivered++;

    try {
      callback({ [record.vectorClock]: record }, null);
    } catch (err) {
      warn('group delivery handler failed:', (err && err.message) || err);
      return;
    }

  }

  /** Tell the sender we stored their message. Also sealed, so it leaks nothing. */
  function sendReceipt(kind, peer, id) {
    const key = recipientKey(peer);
    // Records replayed by the host right after the socket opens arrive before
    // the session is authorized; the engine would reject a receipt then, so
    // wait for `ready`. The UI still sends its read receipt once on screen.
    if (!state.active || !key || !state.ws || state.ws.readyState !== WebSocket.OPEN) return;

    try {
      state.ws.send(JSON.stringify({
        op: kind,
        to: peer,
        box: seal({ t: kind, id }, key)
      }));
    } catch (err) {
      warn(`could not send ${kind}:`, (err && err.message) || err);
    }
  }

  /**
   * True when this exact engine record was already processed in this session.
   * Keyed by the sender's core and the record index; bounded so a long-running
   * session cannot grow without limit.
   */
  function isDuplicateRecord(rec) {
    if (!rec || !rec.from || rec.seq === undefined || rec.seq === null) return false;

    const key = `${rec.from}:${rec.seq}`;
    if (state.recordsSeen.has(key)) return true;

    state.recordsSeen.add(key);
    if (state.recordsSeen.size > 2048) {
      const oldest = state.recordsSeen.values().next().value;
      state.recordsSeen.delete(oldest);
    }
    return false;
  }

  /**
   * A record from the engine. The engine cannot read it; this is the only place
   * it is opened, and only the holder of the private key can do so. Records
   * addressed to someone else simply fail to decrypt and are ignored.
   */
  function onRecord(rec) {
    state.stats.received++;

    // Dedupe before decrypting: a replayed record and a record from a stale
    // engine instance are identical, and delivering both produced a second
    // notification (and would have produced a duplicate message).
    if (isDuplicateRecord(rec)) {
      state.stats.duplicate++;
      return;
    }

    const outer = rec.box || {};

    // A group envelope: `{plain:{g:…}}`, decryptable only with a group key.
    // Tried before the direct first-contact branch because both use `plain`.
    if (outer.plain && typeof outer.plain.g === 'string') {
      state.stats.groupReceived++;
      onGroupBlob(rec, outer.plain.g);
      return;
    }

    // Either a sealed box (normal) or an explicit plain envelope (first contact,
    // before the sender knew our key).
    const inner = outer.plain && typeof outer.plain === 'object'
      ? outer.plain
      : open(outer);

    if (!inner) {
      state.stats.foreign++;
      return;
    }

    if (outer.plain) {
      // A plain envelope is not protected by the recipient's key, so anybody
      // replicating the sender's log can read it. Only the addressee may show
      // it: without this check one contact's first messages to other people
      // appeared inside your conversation with them.
      if (inner.to !== state.floID) {
        state.stats.foreign++;
        return;
      }

      state.stats.plaintextIn++;
      warn('received an unencrypted first message from', rec.from);
    }

    if ((inner.t === 'MESSAGE' || inner.t === 'WALLET') && typeof inner.payload === 'string' &&
        inner.payload.startsWith('__WALLET_CTRL__:')) {
      if (inner.id) sendReceipt('ack', rec.from, inner.id)
      return
    }

    // MESSAGE is the ordinary chat record; CREATE_GROUP and REVOKE_KEY are
    // direct control records sent to a single member during a group handshake.
    const kind = typeof inner.t === 'string' ? inner.t : 'message';
    const type = kind === 'message' ? 'MESSAGE' : kind;

    if (DIRECT_TYPES.has(type)) {
      if (type === 'MESSAGE') state.msgPeers.set(inner.id, rec.from);

      routeDirectItem({
        from: rec.from,
        payload: inner.payload,
        ts: inner.ts,
        pubKey: rec.pubKey,
        kind: type,
        // Records replayed by the host right after the socket opens are the
        // backlog from while the UI was away; they must not ring again.
        live: state.active
      });

      if (type === 'MESSAGE') sendReceipt('ack', rec.from, inner.id);
      return;
    }

    if (inner.t === 'ack' || inner.t === 'read') {
      try {
        window.dispatchEvent(new CustomEvent('rm-p2p-status', {
          detail: { op: inner.t, id: inner.id, by: rec.from }
        }));
      } catch (err) {
        warn('could not emit rm-p2p-status:', (err && err.message) || err);
      }
    }
  }

  // ── group inbound ───────────────────────────────────────────

  /**
   * Try every group key we hold. A record from a group we are not a member of
   * (or one encrypted with a revoked key) simply does not open; nothing about
   * it is trusted.
   */
  function openGroupBlob(blob) {
    const known = groups();

    for (const gid of Object.keys(known)) {
      const key = known[gid] && known[gid].eKey;
      if (typeof key !== 'string' || !key) continue;

      try {
        const json = aesDecrypt(blob, key);
        if (typeof json !== 'string') continue;
        const inner = JSON.parse(json);
        if (inner && inner.t === 'group' && inner.gid === gid) return inner;
      } catch {
        // wrong key: try the next group
      }
    }

    return null;
  }

  function onGroupBlob(rec, blob) {
    const inner = openGroupBlob(blob);
    if (!inner) return bufferGroupBlob(rec, blob);
    dispatchGroup(inner, rec.from, rec.pubKey, rec.order, state.active);
  }

  /** Turn a decrypted group envelope into the record messenger.js expects. */
  function dispatchGroup(inner, from, pubKey, order, live = false) {
    // Group history is ordered by local arrival (the bridge supplies a shared
    // order), not by the sender's clock. A "removed you" record that arrives
    // last must render last even if the admin's device clock is behind.
    const arrival = order ? Number(order) : 0;
    const vc = String(order || inner.id || nextVc());
    const time = Number.isFinite(arrival) && arrival > 0
      ? Math.floor(arrival / 1000)
      : (inner.ts || Date.now());

    // Never hand a disabled group another record: the removed member's inbox
    // may already be closed, but a queued or cross-tab record could still get
    // here.
    const group = groups()[inner.gid];
    if (group && group.disabled) {
      state.stats.groupDropped++;
      return;
    }

    const record = {
      senderID: from,
      receiverID: inner.gid,
      pubKey: pubKey || undefined,
      time,
      type: inner.kind,
      vectorClock: vc
    };

    if (typeof inner.message === 'string') record.message = inner.message;
    if (inner.comment !== undefined) record.comment = inner.comment;

    const callback = state.inbox.get(inner.gid);
    if (!callback) {
      state.queue.push({ receiverID: inner.gid, group: true, record, live });
      state.stats.queued++;

      // Bound the queue: a group whose inbox was closed (left/disabled) will
      // never consume its records, and they must not accumulate forever.
      if (state.queue.length > GROUP_BUFFER_MAX) {
        const stale = state.queue.findIndex((item) => item.group);
        if (stale !== -1) {
          state.queue.splice(stale, 1);
          state.stats.groupDropped++;
        }
      }
      return;
    }

    deliverGroup(callback, record, live);
  }

  function bufferGroupBlob(rec, blob) {
    state.stats.groupBuffered++;

    state.groupBuffer.push({
      from: rec.from,
      blob,
      pubKey: rec.pubKey,
      order: rec.order,
      live: state.active,
      at: Date.now()
    });

    if (state.groupBuffer.length > GROUP_BUFFER_MAX) {
      state.groupBuffer.shift();
      state.stats.groupDropped++;
    }

    scheduleGroupDrain();
  }

  function scheduleGroupDrain() {
    if (state.groupTimer || !state.groupBuffer.length) return;

    state.groupTimer = setTimeout(() => {
      state.groupTimer = null;
      drainGroupBuffer();
      if (state.groupBuffer.length) scheduleGroupDrain();
    }, 2000);

    if (typeof state.groupTimer.unref === 'function') state.groupTimer.unref();
  }

  function drainGroupBuffer() {
    if (!state.groupBuffer.length) return;

    const now = Date.now();
    const keep = [];

    for (const item of state.groupBuffer) {
      const inner = openGroupBlob(item.blob);
      if (inner) {
        dispatchGroup(inner, item.from, item.pubKey, item.order, item.live);
        continue;
      }

      if (now - item.at < GROUP_BUFFER_TTL) {
        keep.push(item);
      } else {
        state.stats.groupDropped++;
      }
    }

    state.groupBuffer = keep;
    if (keep.length) scheduleGroupDrain();
  }

  // ── bridge connection ───────────────────────────────────────

  function connect(floID, pubKey) {
    if (state.closing) return;

    let ws;
    try {
      const token = window.PeercloudNative && window.PeercloudNative.bridgeToken
        ? window.PeercloudNative.bridgeToken()
        : '';
      ws = new WebSocket(token ? BRIDGE_URL + '/?t=' + token : BRIDGE_URL);
    } catch (err) {
      warn('could not open bridge socket:', (err && err.message) || err);
      return scheduleReconnect(floID, pubKey);
    }

    state.ws = ws;
    state.floID = floID;

    ws.onopen = () => {
      state.retry = 0;
      ws.send(JSON.stringify({ op: 'hello', floID, pubKey }));
    };

    ws.onmessage = (event) => {
      if (state.ws !== ws) return;
      let msg;
      try {
        msg = JSON.parse(event.data);
      } catch {
        return;
      }
      handleBridgeMessage(msg, floID, pubKey);
    };

    ws.onerror = () => { /* onclose follows */ };

    ws.onclose = () => {
      if (state.ws !== ws) return;
      if (state.active) warn('bridge disconnected');
      auditUi('bridge-disconnected', { floID: state.floID || '' });
      state.active = false;
      state.ws = null;
      for (const waiter of state.walletRequests.values()) {
        clearTimeout(waiter.timer)
        try { waiter.reject(new Error('wallet bridge disconnected')) } catch {}
      }
      state.walletRequests.clear();

      // A bridge restart creates a fresh engine for this identity, with an
      // empty joined-topic set. Forget ours too, so the next `ready` re-joins
      // contacts and groups instead of assuming the new engine remembers them.
      state.joins.clear();
      state.pendingJoins.clear();

      scheduleReconnect(floID, pubKey);
    };
  }

  function scheduleReconnect(floID, pubKey) {
    if (state.closing) return;

    state.retry = Math.min(state.retry + 1, 6);
    const delay = Math.min(1000 * Math.pow(2, state.retry - 1), 30000);

    setTimeout(() => {
      if (!state.closing) connect(floID, pubKey);
    }, delay);
  }

  function rebindIdentity (floID, pubKey) {
    const old = state.ws;
    state.floID = floID;
    state.active = false;
    state.ws = null;
    for (const waiter of state.walletRequests.values()) {
      clearTimeout(waiter.timer);
      try { waiter.reject(new Error('account switched')); } catch {}
    }
    state.walletRequests.clear();
    state.joins.clear();
    state.pendingJoins.clear();
    if (old) {
      try {
        if (old.readyState === WebSocket.OPEN) old.send(JSON.stringify({ op: 'logout' }));
      } catch {}
      try { old.close(); } catch {}
      setTimeout(() => connect(floID, pubKey), 150);
      return;
    }
    connect(floID, pubKey);
  }

  async function handleBridgeMessage(msg, floID, pubKey) {
    switch (msg.op) {
      case 'challenge': {
        state.coreKey = msg.coreKey;

        // Two signatures on every session, including extra tabs:
        //  - sessionSig: this socket controls the FLO key (nonce-bound)
        //  - bindingSig: the FLO key authorises this Hypercore key
        const sessionSig = await signStatement(msg.sessionStatement, floID);
        if (!sessionSig) return;

        const bindingSig = await signStatement(msg.statement, floID);
        if (!bindingSig) return;

        state.ws.send(JSON.stringify({
          op: 'authorize',
          sessionSig,
          sig: bindingSig
        }));
        return;
      }

      case 'diag': {
        const d = msg;
        const report = {
          online: d.online,
          dhtNodes: d.dhtNodes,
          bootstrapped: d.bootstrapped,
          joined: d.joined.length,
          peers: d.peers.length,
          relays: d.relayKeys.length
        };

        log('diagnostics:', report);

        if (!d.online) warn('the P2P engine is not online');
        else if (!d.dhtNodes) warn('no DHT nodes: this machine cannot reach the public network (firewall?)');
        else if (!d.peers.length) log('DHT reachable but no peer connected yet — the other side may be offline');

        return;
      }

      case 'ready': {
        state.active = true;
        log('P2P transport active for', floID, 'core', String(msg.coreKey).slice(0, 12) + '…');
        auditUi('bridge-ready', { floID: floID || '', admin: !!msg.admin });

        flushPendingSends();
        flushPendingJoins();
        joinKnownPeers();

        // Hand the account key to the Bare bridge so it can verify and notify
        // incoming direct messages while this page is not running.
        registerKey();
        registerGroups();

        // The bridge can come up before rmMessenger.init() has finished. Calling
        // reconnectInbox() then throws on `_loaded.appendix.lastReceived`, so the
        // inbox must wait until the messenger has actually loaded its data.
        try {
          if (await messengerReady()) {
            await rmMessenger.reconnectInbox();
            // Groups/contacts are loaded by now; join their topics too.
            joinKnownPeers();
            registerGroups();
            drainGroupBuffer();
          } else {
            warn('messenger did not finish loading; inbox registration deferred');
          }
        } catch (err) {
          warn('could not re-register inbox:', (err && err.message) || err);
        }

        notifyP2P('P2P messaging active');
        return;
      }

      case 'wallet-progress': {
        window.__walletProgress = window.__walletProgress || []
        window.__walletProgress.push(msg.step)
        try { console.log('[wallet] ' + msg.step) } catch {}
        try {
          if (window.walletUI && typeof window.walletUI.progress === 'function') window.walletUI.progress(msg.step)
        } catch {}
        try {
          const detail = document.getElementById('admin_handoff_detail')
          if (detail && typeof msg.step === 'string') {
            if (msg.step.startsWith('admin-handoff-wallet ')) {
              detail.textContent = 'Checking token ' + msg.step.slice('admin-handoff-wallet '.length).replace(' ', ' — ')
              auditUi('admin-handoff-progress', { wallet: msg.step.slice('admin-handoff-wallet '.length) })
            }
            else if (msg.step.startsWith('admin-handoff-start ')) detail.textContent = 'Preparing ' + msg.step.slice('admin-handoff-start '.length) + ' token(s)…'
          }
        } catch {}
        return
      }

      case 'wallet-list':
      case 'wallet-state':
      case 'wallet-members':
      case 'wallet-search':
      case 'wallet-promote-indexers':
      case 'wallet-directory':
      case 'wallet-public-debug':
      case 'wallet-debug':
      case 'wallet-reconnect':
      case 'wallet-reset':
      case 'wallet-repair':
      case 'wallet-delete':
      case 'wallet-session':
      case 'wallet-create':
      case 'wallet-issue':
      case 'wallet-send':
      case 'wallet-state-key':
      case 'wallet-join-for':
      case 'wallet-join':
      case 'wallet-approve':
      case 'wallet-new-writer':
      case 'wallet-sign-add-request':
      case 'wallet-add-writer':
      case 'wallet-note-add-role':
      case 'wallet-set-role':
      case 'wallet-writer-key':
      case 'wallet-register-holder':
      case 'wallet-admin-handoff':
      case 'wallet-publish-code':
      case 'wallet-publish-invite':
      case 'wallet-invite':
      case 'wallet-fetch-code':
      case 'wallet-fetch-invite':
      case 'wallet-error': {
        const waiter = msg.requestId && state.walletRequests.get(msg.requestId)
        if (!waiter) return
        clearTimeout(waiter.timer)
        state.walletRequests.delete(msg.requestId)
        if (msg.op === 'wallet-error') {
          auditUi('wallet-request-failed', { op: waiter.op || msg.op || '', error: String(msg.error || 'wallet request failed').slice(0, 320) })
          waiter.reject(new Error(msg.error || 'wallet request failed'))
        }
        else if (waiter.list) {
          waiter.resolve({
            wallets: msg.wallets || [],
            role: msg.role || 'holder',
            adminId: msg.adminId || null,
            needsInvite: !!msg.needsInvite
          })
        } else if (waiter.op === 'wallet-invite') {
          waiter.resolve({ code: msg.inviteCode || '', expiresAt: msg.expiresAt || 0 })
        } else if (waiter.op === 'wallet-join') {
          waiter.resolve({ wallet: msg.wallet || null, requestCode: msg.requestCode || '' })
        } else waiter.resolve(msg.wallet || msg)
        return
      }

      case 'wallet-event': {
        window.__walletEventCount = (window.__walletEventCount || 0) + 1;
        window.__walletEventKind = msg.kind || null;
        if (window.walletUI && typeof window.walletUI.refresh === 'function') {
          window.walletUI.refresh(msg.kind)
        }
        return;
      }

      case 'record':
        return onRecord(msg);

      case 'join-ack':
      case 'joined':
        return;

      case 'peer':
        if (msg.connected && msg.pubKey) {
          state.peerKeys.set(msg.floID, msg.pubKey);
          rememberPubKey(msg.floID, msg.pubKey);
        }
        log(`peer ${msg.connected ? 'connected' : 'disconnected'}:`, msg.floID);
        return;

      case 'sent': {
        // The engine appended the record; release the waiting composer.
        const waiter = msg.clientId && state.ackWaiters.get(msg.clientId);
        if (!waiter) return;

        clearTimeout(waiter.timer);
        state.ackWaiters.delete(msg.clientId);

        // A group message must also land in our own group inbox: the supernode
        // used to echo it back to the sender, and that is what updates the
        // admin's own group info and writes the message to IndexedDB.
        if (waiter.groupID) {
          dispatchGroup({
            t: 'group',
            gid: waiter.groupID,
            kind: waiter.kind,
            id: waiter.vc,
            ts: waiter.time,
            message: waiter.message,
            comment: waiter.comment
          }, state.floID, selfPubKey(), msg.order);
        } else if (waiter.echoSelf) {
          // REVOKE_KEY is sent to every remaining member, including the admin,
          // and the admin's own group key is updated by processing it.
          routeDirectItem({
            from: state.floID,
            payload: wirePayload(waiter.message),
            ts: waiter.time,
            pubKey: selfPubKey(),
            kind: waiter.type
          });
        }

        waiter.resolve({
          vectorClock: waiter.vc,
          time: waiter.time,
          receiverID: waiter.groupID || waiter.receiverID
        });
        return;
      }

      case 'error': {
        // An error tagged with a clientId belongs to one specific send.
        const waiter = msg.clientId && state.ackWaiters.get(msg.clientId);
        if (waiter) {
          clearTimeout(waiter.timer);
          state.ackWaiters.delete(msg.clientId);
          waiter.reject(msg.message || 'P2P send failed');
          return;
        }

        return warn('engine error:', msg.message);
      }

      default:
        return;
    }
  }

  /**
   * Resolve true once rmMessenger has loaded its local data.
   *
   * `rmMessenger.chats` is a getter over the internal `_loaded` object, so it is
   * `undefined` until init() has restored appendix/chats from IndexedDB. Using it
   * as the readiness signal avoids depending on internals that are not exported.
   */
  function messengerReady(timeoutMs = 20000) {
    return new Promise((resolve) => {
      const started = Date.now();

      const check = () => {
        if (typeof rmMessenger === 'undefined' || typeof rmMessenger.reconnectInbox !== 'function') {
          return finish(false);
        }
        if (rmMessenger.chats !== undefined) return finish(true);
        if (Date.now() - started > timeoutMs) return finish(false);
        setTimeout(check, 100);
      };

      let done = false;
      const finish = (value) => {
        if (done) return;
        done = true;
        resolve(value);
      };

      check();
    });
  }

  async function signStatement(statement, floID) {
    try {
      if (typeof statement !== 'string' || !statement.length) {
        warn('bridge did not provide a statement to sign');
        return null;
      }

      let privKey = floDapps && floDapps.user ? floDapps.user.private : null;
      if (privKey instanceof Promise) privKey = await privKey;

      if (typeof privKey !== 'string' || !privKey.length) {
        warn('private key unavailable (locked account?); P2P stays offline');
        notifyP2P('Unlock your account to use P2P messaging', 'error');
        return null;
      }

      if (floCrypto.getFloID(privKey) !== floID) {
        warn('private key does not match the signed-in FLO ID');
        return null;
      }

      return floCrypto.signData(statement, privKey);
    } catch (err) {
      warn('could not sign:', (err && err.message) || err);
      return null;
    }
  }

  // ── discovery ───────────────────────────────────────────────

  /**
   * Join the discovery topics of people/groups we care about. Joining is
   * idempotent (the engine keeps a set) and cheap, so it is safe to call often.
   */
  function joinPeers(ids) {
    const fresh = [];

    for (const id of ids) {
      if (!id || id === state.floID || state.joins.has(id)) continue;
      state.joins.add(id);
      fresh.push(id);
    }

    if (!fresh.length) return;

    if (state.active && state.ws && state.ws.readyState === WebSocket.OPEN) {
      state.ws.send(JSON.stringify({ op: 'join', peers: fresh }));
      log('joining discovery topics for', fresh.length, 'peer(s)/group(s)');
    } else {
      // Remember them: the engine is not online yet.
      for (const id of fresh) state.pendingJoins.add(id);
    }
  }

  function flushPendingJoins() {
    if (!state.pendingJoins.size) return;

    const peers = Array.from(state.pendingJoins);
    state.pendingJoins.clear();

    if (state.ws && state.ws.readyState === WebSocket.OPEN) {
      state.ws.send(JSON.stringify({ op: 'join', peers }));
      log('joining discovery topics for', peers.length, 'queued peer(s)/group(s)');
    }
  }

  function joinKnownPeers() {
    const peers = new Set();

    if (typeof floGlobals !== 'undefined' && floGlobals.contacts) {
      Object.keys(floGlobals.contacts).forEach((id) => peers.add(id));
    }

    if (typeof rmMessenger !== 'undefined' && rmMessenger.chats) {
      Object.keys(rmMessenger.chats).forEach((id) => peers.add(id));
    }

    // Every group is a discovery topic of its own. Members find each other
    // there without having to know the full member list in advance.
    for (const gid of Object.keys(groups())) peers.add(gid);

    if (state.floID) peers.delete(state.floID);

    joinPeers(Array.from(peers));
  }

  function notifyP2P(message, kind) {
    try {
      if (typeof notify === 'function') notify(message, kind || 'success');
    } catch { /* notification components may not be ready */ }
  }

  // ── startup ─────────────────────────────────────────────────

  function waitForIdentity() {
    return new Promise((resolve) => {
      const timer = setInterval(() => {
        try {
          if (typeof floDapps !== 'undefined' && floDapps.user && floDapps.user.id) {
            const floID = floDapps.user.id;
            const pubKey = floDapps.user.public;
            if (floID && pubKey) {
              clearInterval(timer);
              resolve({ floID, pubKey });
            }
          }
        } catch { /* not ready yet */ }
      }, 250);
    });
  }

  installShims();

  // Signing in with another account happens inside the same WebView. The
  // adapter must follow that change or it keeps talking to the previous
  // account's Bare session (including that account's wallet list).
  setInterval(() => {
    if (state.closing) return;
    try {
      if (typeof floDapps === 'undefined' || !floDapps.user) return;
      const floID = floDapps.user.id;
      const pubKey = floDapps.user.public;
      if (floID && pubKey && state.floID && floID !== state.floID) {
        log('identity changed:', floID);
        rebindIdentity(floID, pubKey);
      }
    } catch {}
  }, 1000);

  waitForIdentity().then(({ floID, pubKey }) => {
    log('identity detected:', floID);
    // The app never stores its own public key in `user.pubKeys`, but
    // revokeKey() sends a sealed REVOKE_KEY record to every remaining member —
    // including the admin. Without this entry sendRaw() refuses with
    // "recipient's pubKey not found". The key is ours and derived from the FLO
    // private key, so storing it is safe.
    rememberPubKey(floID, pubKey);
    connect(floID, pubKey);
  });

  // New contacts and groups can appear long after startup. Re-scan periodically
  // so their topics get joined without a refresh; joinPeers() ignores repeats.
  const joinSweep = setInterval(() => {
    if (state.active) {
      joinKnownPeers();
      registerGroups();
    }
  }, 60000);
  if (joinSweep && typeof joinSweep.unref === 'function') joinSweep.unref();

  function waitForBridge (timeout = 15000) {
    if (state.active) return Promise.resolve()
    return new Promise((resolve, reject) => {
      const started = Date.now()
      const timer = setInterval(() => {
        if (state.active) {
          clearInterval(timer)
          resolve()
        } else if (Date.now() - started > timeout) {
          clearInterval(timer)
          reject(new Error('wallet bridge is not ready'))
        }
      }, 200)
    })
  }

  function canonicalJson (value) {
    if (value === null || typeof value !== 'object') return JSON.stringify(value)
    if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']'
    const keys = Object.keys(value).sort()
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}'
  }

  async function localWalletJoin (code, forcedWriterKey) {
    const prefix = 'ranchimall-wallet:2:'
    if (typeof code !== 'string' || !code.startsWith(prefix)) throw new Error('invalid invite code')
    const b64 = code.slice(prefix.length).replace(/-/g, '+').replace(/_/g, '/')
    const binary = atob(b64.padEnd(Math.ceil(b64.length / 4) * 4, '='))
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0))
    if (bytes.length < 37) throw new Error('invalid invite code')
    const exp = ((bytes[32] << 24) | (bytes[33] << 16) | (bytes[34] << 8) | bytes[35]) >>> 0
    if (exp < Math.floor(Date.now() / 1000)) throw new Error('this invite has expired')
    const key = Array.from(bytes.subarray(0, 32)).map((b) => b.toString(16).padStart(2, '0')).join('')
    const assetLen = bytes[36]
    const asset = new TextDecoder().decode(bytes.subarray(37, 37 + assetLen))

    let writerKey = forcedWriterKey
    let writerSecret = ''
    if (!writerKey) {
      const generated = await walletRequest('wallet-new-writer')
      writerKey = generated && generated.writerKey
      writerSecret = generated && generated.writerSecret || ''
      if (!writerKey) throw new Error('wallet writer key is not available')
    }

    let priv = floDapps && floDapps.user ? floDapps.user.private : null
    if (priv && typeof priv.then === 'function') priv = await priv
    if (typeof priv !== 'string' || !priv) throw new Error('wallet key is not available')
    const account = state.floID
    const pubKey = selfPubKey()
    const statement = canonicalJson({
      domain: 'ranchimall-ledger-bind-v1',
      ledgerKey: key,
      account,
      publicKey: pubKey,
      writerKey
    })
    const sig = floCrypto.signData(statement, priv)
    const join = { k: key, w: writerKey, a: account, p: pubKey, s: sig, n: asset }
    return {
      code: 'ranchimall-join:1:' + btoa(JSON.stringify(join)),
      key,
      asset,
      writerKey,
      writerSecret
    }
  }

  async function signWalletInvite (payload) {
    let priv = floDapps && floDapps.user ? floDapps.user.private : null
    if (priv && typeof priv.then === 'function') priv = await priv
    if (typeof priv !== 'string' || !priv) throw new Error('wallet key is not available')
    const body = {
      ...payload,
      admin: state.floID,
      pubKey: selfPubKey(),
      signer: state.floID
    }
    const sig = floCrypto.signData(canonicalJson({ domain: 'ranchimall-ledger-v1', body }), priv)
    return { ...body, sig }
  }

  async function walletRequest(op, payload = {}) {
    await waitForBridge()
    return new Promise((resolve, reject) => {
      if (!state.ws || state.ws.readyState !== WebSocket.OPEN) {
        return reject(new Error('wallet bridge is not connected'))
      }
      const requestId = 'wallet-' + Date.now() + '-' + Math.random().toString(36).slice(2, 8)
      const waitMs = ['wallet-admin-handoff'].includes(op)
        ? 300000
        : (['wallet-join','wallet-approve','wallet-issue','wallet-send','wallet-create','wallet-add-writer','wallet-join-for','wallet-state-key','wallet-writer-key','wallet-publish-invite','wallet-fetch-invite','wallet-publish-code','wallet-fetch-code'].includes(op) ? 90000 : 20000)
      const timer = setTimeout(() => {
        state.walletRequests.delete(requestId)
        auditUi('sync-timeout', { op })
        reject(new Error('wallet request timed out'))
      }, waitMs)
      state.walletRequests.set(requestId, {
        resolve, reject, timer,
        op,
        list: op === 'wallet-list'
      })
      try {
        state.ws.send(JSON.stringify({ op, requestId, ...payload }))
      } catch (err) {
        clearTimeout(timer)
        state.walletRequests.delete(requestId)
        reject(err)
      }
    })
  }

  window.rmp2p = {
    get active() { return state.active; },
    get floID() { return state.floID; },
    get coreKey() { return state.coreKey; },
    // Live counters: received (from the engine) -> queued (no inbox yet) ->
    // delivered (handed to messenger). If received climbs while delivered does
    // not, the drop is between the engine and the inbox callback.
    get stats() {
      return {
        ...state.stats,
        inboxes: state.inbox.size,
        queue: state.queue.length,
        groupBuffer: state.groupBuffer.length
      };
    },
    bridgeUrl: BRIDGE_URL,
    /**
     * Ask the bridge what it can actually see, and print it. The useful number
     * is dhtNodes: 0 means this machine cannot reach the public DHT at all, so
     * no peer will ever be found — a firewall/network problem, not a code one.
     */
    diag() {
      if (!state.ws || state.ws.readyState !== WebSocket.OPEN) {
        log('diag: bridge is not connected');
        return null;
      }

      const id = `diag-${Date.now()}`;
      state.ws.send(JSON.stringify({ op: 'diag', clientId: id }));
      return id;
    },
    join(peers) {
      if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return false;
      state.ws.send(JSON.stringify({ op: 'join', peers: [].concat(peers) }));
      return true;
    },
    wallet: {
      list: async () => {
        const result = await walletRequest('wallet-list')
        if (!result || result.role === 'issuer') return result
        const me = state.floID
        result.wallets = (result.wallets || []).filter((w) => w.account === me)
        result.needsInvite = result.wallets.length === 0
        return result
      },
      state: (walletId) => walletRequest('wallet-state', { walletId }),
      members: (walletId) => walletRequest('wallet-members', { walletId }),
      debug: (walletId) => walletRequest('wallet-debug', { walletId }),
      reconnect: (walletId) => walletRequest('wallet-reconnect', { walletId }),
      resetWallet: (walletId) => walletRequest('wallet-reset', { walletId }),
      repairWallet: (walletId) => walletRequest('wallet-repair', { walletId }),
      deleteWallet: (walletId) => walletRequest('wallet-delete', { walletId, confirm: 'DELETE_WALLET' }),
      session: () => walletRequest('wallet-session', {}),
      create: (data) => walletRequest('wallet-create', data),
      issue: (walletId, amount) => walletRequest('wallet-issue', { walletId, amount }),
      invite: (walletId) => walletRequest('wallet-invite', { walletId }),
      join: (code) => walletRequest('wallet-join', { code }),
      localJoin: (code, writerKey) => localWalletJoin(code, writerKey),
      registerHolder: (data) => walletRequest('wallet-register-holder', data),
      newWriter: () => walletRequest('wallet-new-writer'),
      signAddRequest: (payload) => {
        const { op, proof, ...rest } = payload || {}
        return walletRequest('wallet-sign-add-request', rest)
      },
      stateByKey: (key, asset, name, writerKey, writerSecret) => walletRequest('wallet-state-key', { key, asset, name, writerKey, writerSecret }),
      joinForWallet: (key, asset) => walletRequest('wallet-join-for', { key, asset }),
      writerCoreKey: (publicKey) => walletRequest('wallet-writer-key', { publicKey }),
      addWriterToBase: (walletId, writerKey, account, pubKey) => walletRequest('wallet-add-writer', { walletId, writerKey, account, pubKey }),
      noteAddRole: (walletId, account, role) => walletRequest('wallet-note-add-role', { walletId, account, role }),
      setRole: (walletId, account, role) => walletRequest('wallet-set-role', { walletId, account, role }),
      search: (floID) => walletRequest('wallet-search', { floID }),
      promoteIndexers: () => walletRequest('wallet-promote-indexers', {}),
      directory: () => walletRequest('wallet-directory', {}),
      publicDebug: (key) => walletRequest('wallet-public-debug', { key }),
      publishCode: (code, request) => walletRequest('wallet-publish-code', { code, request }),
      publishInvite: (code, invite) => walletRequest('wallet-publish-invite', { code, invite }),
      fetchInvite: (code) => walletRequest('wallet-fetch-invite', { code }),
      fetchCode: (code) => walletRequest('wallet-fetch-code', { code }),
      sendControl: (to, payload) => {
        if (!recipientKey(to)) {
          return Promise.reject(new Error('Recipient public key is unknown. Message them once first.'))
        }
        return floCloudAPI.sendApplicationData(
          '__WALLET_CTRL__:' + JSON.stringify(payload),
          'WALLET',
          { receiverID: to }
        )
      },
      approve: (code) => walletRequest('wallet-approve', { code }),
      send: (walletId, to, amount) => walletRequest('wallet-send', { walletId, to, amount }),
      handoffAdmin: () => walletRequest('wallet-admin-handoff', {}),
      signInvite: (payload) => signWalletInvite(payload)
    },
    markRead(messageId) {
      const peer = state.msgPeers.get(messageId);
      if (!peer) return false;
      sendReceipt('read', peer, messageId);
      return true;
    },
    disconnect() {
      state.closing = true;
      if (state.ws) {
        // Explicit sign-out: tell the host to forget the decryption key and
        // the session. A plain socket close (activity destroyed) must NOT do
        // this, or background notifications would stop.
        try { state.ws.send(JSON.stringify({ op: 'logout' })); } catch { /* closing */ }
        state.ws.close();
      }
    }
  };

  log('adapter ready, bridge at', BRIDGE_URL);
})();
