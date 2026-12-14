'use strict';

/**
 * group-test.js — deterministic end-to-end test for group chat over the P2P
 * transport, without a browser, a DHT or any network.
 *
 * It loads the unmodified app (`app/scripts/messenger.js`), the real P2P
 * adapter, and drives them through a fake bridge socket exactly as
 * bridge-server.js would: handshake, `record` events, `sent` acks. IndexedDB is
 * replaced by an in-memory store with the same compactIDB surface.
 *
 * Run with: npm run test:group
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const nodeCrypto = require('node:crypto');

const ROOT = path.join(__dirname, '..');
const APP = path.join(ROOT, '..', 'app', 'scripts');
const ADAPTER = path.join(ROOT, 'public', 'messenger-adapter.js');

const SOURCE = {
  messenger: fs.readFileSync(path.join(APP, 'messenger.js'), 'utf8'),
  adapter: fs.readFileSync(ADAPTER, 'utf8')
};

const DEBUG = !!process.env.DEBUG_GROUP_TEST;

// ── shared crypto context ──────────────────────────────────────
// One browser-like context provides Crypto.AES (lib.js) and floCrypto to every
// simulated tab. They are pure functions of their inputs, so sharing is safe.

function browserGlobals(extra = {}) {
  const sandbox = Object.assign({
    console,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    URL,
    URLSearchParams,
    TextEncoder,
    TextDecoder,
    Buffer,
    process,
    require,
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    atob: (b) => Buffer.from(b, 'base64').toString('binary'),
    navigator: { userAgent: 'node', plugins: [], mimeTypes: [], cookieEnabled: false, language: 'en' },
    screen: { height: 1080, width: 1920, colorDepth: 24, availHeight: 1080, availWidth: 1920, pixelDepth: 24 },
    location: { search: '', hash: '' },
    history: { length: 0 }
  }, extra);

  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  return sandbox;
}

function loadCryptoContext() {
  const sandbox = browserGlobals();
  sandbox.floGlobals = { blockchain: 'FLO', application: 'messenger', adminID: 'FMRsefPydWznGWneLqi4ABeQAJeFvtS3aQ' };
  vm.createContext(sandbox);

  for (const file of ['lib.js', 'floCrypto.js']) {
    const p = path.join(APP, file);
    vm.runInContext(fs.readFileSync(p, 'utf8'), sandbox, { filename: p });
  }

  assert.ok(sandbox.Crypto && sandbox.Crypto.AES, 'lib.js must expose Crypto.AES');
  assert.ok(sandbox.floCrypto && sandbox.floCrypto.generateNewID, 'floCrypto must load');
  return sandbox;
}

const cryptoCtx = loadCryptoContext();
const Crypto = cryptoCtx.Crypto;
const floCrypto = cryptoCtx.floCrypto;

function freshId() {
  return floCrypto.generateNewID();
}

function randomHex(bytes) {
  return nodeCrypto.randomBytes(bytes).toString('hex');
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(predicate, timeout = 4000, label = 'condition') {
  const started = Date.now();
  for (;;) {
    let value;
    try {
      value = predicate();
    } catch {
      value = false;
    }
    if (value) return value;
    if (Date.now() - started > timeout) throw new Error(`timed out waiting for ${label}`);
    await sleep(10);
  }
}

// ── in-memory compactIDB ───────────────────────────────────────

function clone(value) {
  if (value === undefined) return undefined;
  return JSON.parse(JSON.stringify(value));
}

function createIDB() {
  const stores = new Map();
  let autoKey = 0;

  const store = (obs) => {
    if (!stores.has(obs)) stores.set(obs, new Map());
    return stores.get(obs);
  };

  return {
    // test-only direct access
    seed(obs, key, value) { store(obs).set(String(key), clone(value)); },
    dump(obs) { return Object.fromEntries(store(obs)); },

    initDB() { return Promise.resolve('Database initiated'); },
    setDefaultDB() {},

    addData(obs, data, key = false) {
      const map = store(obs);
      const k = key === false ? `auto-${autoKey++}` : String(key);
      if (map.has(k)) return Promise.reject('Data already exists');
      map.set(k, clone(data));
      return Promise.resolve('Data added');
    },

    writeData(obs, data, key = false) {
      const map = store(obs);
      const k = key === false ? `auto-${autoKey++}` : String(key);
      map.set(k, clone(data));
      return Promise.resolve('Data written');
    },

    readData(obs, key) {
      return Promise.resolve(clone(store(obs).get(String(key))));
    },

    readAllData(obs) {
      return Promise.resolve(clone(Object.fromEntries(store(obs))));
    },

    searchData(obs, options = {}) {
      const lower = options.atKey || options.lowerKey || 0;
      const upper = options.atKey || options.upperKey || false;
      const out = {};
      const keys = Array.from(store(obs).keys()).sort();
      if (options.reverse || options.lastOnly) keys.reverse();

      for (const key of keys) {
        if (upper !== false && (key < lower || key > upper)) continue;
        if (upper === false && key < lower) continue;
        out[key] = clone(store(obs).get(key));
        if (options.limit && Object.keys(out).length >= options.limit) break;
        if (options.lastOnly) break;
      }

      return Promise.resolve(out);
    },

    removeData(obs, key) {
      store(obs).delete(String(key));
      return Promise.resolve('Data removed');
    }
  };
}

// ── fake bridge socket ─────────────────────────────────────────

function createWebSocketEnv() {
  const instances = [];

  class FakeWebSocket {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;

    constructor(url) {
      this.url = url;
      this.readyState = 0;
      this.sent = [];
      this.autoAck = true;
      this.onopen = null;
      this.onmessage = null;
      this.onclose = null;
      this.onerror = null;
      instances.push(this);

      setTimeout(() => {
        if (this.readyState !== 0) return;
        this.readyState = 1;
        if (this.onopen) this.onopen();
      }, 0);
    }

    send(raw) {
      if (this.readyState !== 1) throw new Error('socket is not open');
      const msg = JSON.parse(raw);
      this.sent.push(msg);

      // Stand in for bridge-server.js: append + {op:'sent'}. The error path is
      // tested by setting autoAck = false.
      if (this.autoAck && (msg.op === 'send' || msg.op === 'ack' || msg.op === 'read')) {
        setTimeout(() => {
          this.receive({ op: msg.op === 'send' ? 'sent' : `${msg.op}-stored`, to: msg.to, clientId: msg.clientId || null, seq: 0 });
        }, 0);
      }
    }

    close() {
      if (this.readyState === 3) return;
      this.readyState = 3;
      if (this.onclose) this.onclose();
    }

    receive(obj) {
      if (this.onmessage) this.onmessage({ data: JSON.stringify(obj) });
    }
  }

  return { FakeWebSocket, instances };
}

// ── one simulated browser tab ──────────────────────────────────

function createClient(label, id = freshId()) {
  const wsEnv = createWebSocketEnv();
  const idb = createIDB();
  const pubKeys = {};
  const contacts = {};
  const notifications = [];
  const innerLogs = [];

  const quiet = (...args) => {
    innerLogs.push(args.map(String).join(' '));
    if (DEBUG) console.log(`[${label}]`, ...args);
  };

  const silentConsole = { log: quiet, info: quiet, warn: quiet, error: quiet, debug: quiet, trace: quiet };

  const localStorage = (() => {
    const map = new Map();
    return {
      getItem: (k) => (map.has(k) ? map.get(k) : null),
      setItem: (k, v) => map.set(k, String(v)),
      removeItem: (k) => map.delete(k)
    };
  })();
  localStorage.setItem('messenger#activeChain', 'FLO');

  const floDapps = {
    root: 'messenger-root',
    startUpOptions: { cloud: false },
    user: {
      get id() { return id.floID; },
      get public() { return id.pubKey; },
      get private() { return id.privKey; },
      decrypt(box) { return floCrypto.decryptData(box, id.privKey); },
      get_contact(floID) { return contacts[floID] || floID; },
      get_pubKey(floID) { return pubKeys[floID] || null; },
      get db_name() { return 'floDapps#' + floCrypto.toFloID(id.floID); }
    },
    storePubKey(floID, pubKey) {
      if (!pubKey) return Promise.resolve('skipped');
      pubKeys[floID] = pubKey;
      return Promise.resolve('pubKey stored');
    },
    storeContact(floID, name) {
      contacts[floID] = name;
      return Promise.resolve('contact stored');
    }
  };

  const floGlobals = {
    application: 'messenger',
    contacts,
    pubKeys,
    myFloID: id.floID,
    settings: {},
    generalData: {},
    isMobileView: false,
    loaded: true,
    viewingDetailsOfAddress: ''
  };

  const floCloudAPI = {
    nodes: {},
    SNStorageID: '',
    SNStorageName: '',
    init: () => Promise.resolve('no cloud'),
    user: () => undefined,
    util: { decodeMessage: (m) => m, encodeMessage: (m) => m },
    sendApplicationData: () => Promise.reject('cloud transport removed (P2P-only build)'),
    requestApplicationData: () => Promise.reject('cloud transport removed (P2P-only build)'),
    closeRequest: () => Promise.resolve('nothing to close')
  };

  const floBlockchainAPI = {
    readData: () => Promise.resolve({ items: [], lastItem: null }),
    writeData: () => Promise.resolve('ok'),
    writeDataMultiple: () => Promise.resolve('ok')
  };

  const sandbox = browserGlobals({
    console: silentConsole,
    location: { search: '?p2p=1', hash: '' },
    localStorage,
    document: { currentScript: { dataset: { port: '8787' } } },
    WebSocket: wsEnv.FakeWebSocket,
    CustomEvent: class CustomEvent {
      constructor(type, options) {
        this.type = type;
        this.detail = options && options.detail;
      }
    },
    dispatchEvent: () => {},
    Crypto,
    floCrypto,
    floGlobals,
    floDapps,
    floCloudAPI,
    compactIDB: idb,
    floBlockchainAPI,
    floEthereum: { ethAddressFromCompressedPublicKey: () => null },
    btcOperator: { convert: { legacy2bech: (x) => x }, util: {}, validateAddress: () => null },
    notify: (message, kind) => notifications.push({ message, kind })
  });

  vm.createContext(sandbox);
  vm.runInContext(SOURCE.messenger, sandbox, { filename: 'messenger.js' });
  vm.runInContext(SOURCE.adapter, sandbox, { filename: 'messenger-adapter.js' });

  assert.ok(sandbox.rmMessenger, `${label}: rmMessenger must load`);
  assert.ok(sandbox.rmp2p, `${label}: adapter must install window.rmp2p`);

  const client = {
    label,
    id,
    sandbox,
    idb,
    wsEnv,
    pubKeys,
    contacts,
    notifications,
    logs: innerLogs,
    groupInbox: [],
    directInbox: [],
    _pumped: 0,

    get rmMessenger() { return sandbox.rmMessenger; },
    get rmp2p() { return sandbox.rmp2p; },
    socket() { return wsEnv.instances[wsEnv.instances.length - 1]; },

    async init() {
      await new Promise((resolve, reject) => sandbox.rmMessenger.init().then(resolve, reject));
    }
  };

  sandbox.rmMessenger.renderUI.groupChat = (data) => client.groupInbox.push(data);
  sandbox.rmMessenger.renderUI.directChat = (data) => client.directInbox.push(data);
  sandbox.rmMessenger.renderUI.chats = () => {};
  sandbox.rmMessenger.renderUI.mails = () => {};
  sandbox.rmMessenger.renderUI.marked = () => {};
  sandbox.rmMessenger.renderUI.onChatMigrated = () => {};

  return client;
}

/** Complete the bridge handshake exactly as bridge-server.js does. */
async function connectBridge(client) {
  await waitFor(
    () => client.socket() && client.socket().sent.some((m) => m.op === 'hello'),
    6000,
    `${client.label}: hello`
  );

  const ws = client.socket();
  const coreKey = randomHex(32);
  const nonce = randomHex(16);
  const BINDING = 'ranchimall-p2p-binding-v1';

  ws.receive({
    op: 'challenge',
    floID: client.id.floID,
    coreKey,
    nonce,
    sessionStatement: `${BINDING}|${coreKey}|${nonce}`,
    statement: `${BINDING}|${coreKey}`
  });

  await waitFor(() => ws.sent.some((m) => m.op === 'authorize'), 4000, `${client.label}: authorize`);

  ws.receive({ op: 'ready', floID: client.id.floID, coreKey });

  await waitFor(() => client.rmp2p.active, 4000, `${client.label}: adapter active`);
  return ws;
}

/**
 * Forward everything the fake bridge saw us send to another simulated peer.
 * Real delivery goes through Hypercore replication; here it is explicit.
 */
let pumpOrder = 0;

function pump(from, to) {
  const ws = from.socket();
  const fresh = ws.sent.slice(from._pumped);
  from._pumped = ws.sent.length;

  let forwarded = 0;
  for (const msg of fresh) {
    if (msg.op !== 'send') continue;
    to.socket().receive({
      op: 'record',
      from: from.id.floID,
      seq: 0,
      kind: 'message',
      box: msg.box,
      pubKey: from.id.pubKey,
      // Same contract as bridge-server.js: a shared arrival order, so the
      // recipient can order records by when they arrived, not by clocks.
      // Keep it ahead of any local send vector clock from the same millisecond.
      order: String(pumpOrder = Math.max(Date.now() * 1000 + 1000, pumpOrder + 1))
    });
    forwarded++;
  }
  return forwarded;
}

async function waitForGroupMessage(client, groupID, text, timeout = 4000) {
  const started = Date.now();
  for (;;) {
    const chat = await client.rmMessenger.getChat(groupID);
    const hit = Object.values(chat).find((m) => m.message === text);
    if (hit) return hit;
    if (Date.now() - started > timeout) throw new Error(`${client.label}: timed out waiting for "${text}"`);
    await sleep(20);
  }
}

async function waitForDirectMessage(client, peerID, text, timeout = 4000) {
  const started = Date.now();
  for (;;) {
    const chat = await client.rmMessenger.getChat(peerID);
    const hit = Object.values(chat).find((m) => m.message === text);
    if (hit) return hit;
    if (Date.now() - started > timeout) throw new Error(`${client.label}: timed out waiting for direct "${text}"`);
    await sleep(20);
  }
}

async function waitForStoredGroupDisabled(client, groupID, timeout = 4000) {
  const started = Date.now();
  for (;;) {
    const stored = await client.idb.readData('groups', groupID);
    if (stored && stored.disabled === true) return stored;
    if (Date.now() - started > timeout) throw new Error(`${client.label}: group was not disabled in IndexedDB`);
    await sleep(20);
  }
}

function lastGroupInboxMessages(client) {
  const inbox = client.groupInbox[client.groupInbox.length - 1];
  assert.ok(inbox, `${client.label}: no group inbox event`);
  return Object.values(inbox.messages);
}

function decodeGroupBox(box, key) {
  assert.ok(box && box.plain && typeof box.plain.g === 'string', 'expected a group envelope');
  const inner = JSON.parse(Crypto.AES.decrypt(box.plain.g, key));
  return inner;
}

// ── tests ──────────────────────────────────────────────────────

test('group: create, send, seal, own echo, discovery topic', async () => {
  const alice = createClient('alice');
  await connectBridge(alice);
  await alice.init();

  const group = await alice.rmMessenger.createGroup('Team', 'test group');
  const gid = group.groupID;
  const eKey = group.eKey;

  assert.ok(eKey, 'createGroup returns the plaintext group key');

  // The group address is joined as a discovery topic.
  await waitFor(
    () => alice.socket().sent.some((m) => m.op === 'join' && m.peers.includes(gid)),
    3000,
    'join group topic'
  );

  await alice.rmMessenger.sendGroupMessage('hello team', gid);

  const send = alice.socket().sent.filter((m) => m.op === 'send').pop();
  assert.equal(send.to, gid, 'group record is addressed to the group ID');

  const inner = decodeGroupBox(send.box, eKey);
  assert.equal(inner.t, 'group');
  assert.equal(inner.gid, gid);
  assert.equal(inner.kind, 'GROUP_MSG');
  assert.equal(Crypto.AES.decrypt(inner.message, eKey), 'hello team');

  // The sender's own record came back through the local group inbox, exactly
  // like the supernode used to echo it.
  await waitFor(() => alice.groupInbox.length > 0, 3000, 'own group echo');

  const echoed = lastGroupInboxMessages(alice);
  assert.equal(echoed.length, 1);
  assert.equal(echoed[0].sender, alice.id.floID);
  assert.equal(echoed[0].groupID, gid);
  assert.equal(echoed[0].message, 'hello team');

  // And it was persisted under `${groupID}|${vectorClock}`.
  const stored = await waitForGroupMessage(alice, gid, 'hello team');
  assert.equal(stored.sender, alice.id.floID);
  assert.equal(stored.groupID, gid);

  const chat = await alice.rmMessenger.getChat(gid);
  const keys = Object.keys(chat);
  assert.ok(keys.every((k) => k.startsWith(`${gid}|`)), 'group history is keyed by groupID|vc');
});

test('group: member handshake, two-way traffic, filtering and key rotation', async () => {
  const alice = createClient('alice');
  const bob = createClient('bob');
  const mallory = freshId();

  await connectBridge(alice);
  await connectBridge(bob);
  await alice.init();
  await bob.init();

  const group = await alice.rmMessenger.createGroup('Ops', '');
  const gid = group.groupID;
  const oldKey = group.eKey;

  // Alice learned Bob's key from the authenticated handshake, as the engine
  // would have told her. addGroupMembers() refuses members without a pubKey.
  alice.socket().receive({ op: 'peer', floID: bob.id.floID, connected: true, pubKey: bob.id.pubKey });
  await waitFor(() => alice.pubKeys[bob.id.floID] === bob.id.pubKey, 3000, 'handshake key stored');

  await alice.rmMessenger.addGroupMembers(gid, [bob.id.floID]);
  pump(alice, bob);

  await waitFor(() => bob.rmMessenger.groups[gid], 4000, 'bob received CREATE_GROUP');
  await waitFor(
    () => bob.rmMessenger.groups[gid].members.includes(bob.id.floID),
    4000,
    'bob applied ADD_MEMBERS'
  );

  assert.ok(alice.rmMessenger.groups[gid].members.includes(bob.id.floID), 'admin applied ADD_MEMBERS');
  assert.ok(bob.socket().sent.some((m) => m.op === 'join' && m.peers.includes(gid)), 'bob joined group topic');

  // Two-way traffic.
  await bob.rmMessenger.sendGroupMessage('hi from bob', gid);
  pump(bob, alice);

  const onAlice = await waitForGroupMessage(alice, gid, 'hi from bob');
  assert.equal(onAlice.sender, bob.id.floID);

  await alice.rmMessenger.sendGroupMessage('hi from alice', gid);
  pump(alice, bob);

  const onBob = await waitForGroupMessage(bob, gid, 'hi from alice');
  assert.equal(onBob.sender, alice.id.floID);

  // A record from someone outside the member list never reaches the UI/IDB.
  const before = Object.keys(await bob.rmMessenger.getChat(gid)).length;
  const forged = {
    v: 1, t: 'group', gid, kind: 'GROUP_MSG',
    id: String(Date.now() * 1000 + 999), ts: Date.now(),
    message: Crypto.AES.encrypt('from a stranger', bob.rmMessenger.groups[gid].eKey)
  };
  bob.socket().receive({
    op: 'record',
    from: mallory.floID,
    seq: 0,
    kind: 'message',
    box: { plain: { g: Crypto.AES.encrypt(JSON.stringify(forged), bob.rmMessenger.groups[gid].eKey) } },
    pubKey: mallory.pubKey
  });
  await sleep(80);
  const after = Object.keys(await bob.rmMessenger.getChat(gid)).length;
  assert.equal(after, before, 'message from a non-member must be ignored');

  // Remove Bob: RM_MEMBERS reaches him, then REVOKE_KEY rotates the key for the
  // admin herself (self-addressed direct record → local echo).
  await alice.rmMessenger.rmGroupMembers(gid, [bob.id.floID]);
  pump(alice, bob);

  const newKey = alice.rmMessenger.groups[gid].eKey;
  assert.notEqual(newKey, oldKey, 'admin rotated the group key');
  assert.ok(!alice.rmMessenger.groups[gid].members.includes(bob.id.floID), 'bob removed from members');

  await waitForStoredGroupDisabled(bob, gid);

  assert.equal(bob.rmMessenger.groups[gid].disabled, true, 'removed member group is disabled in memory');

  let removalKey = null;
  let removalEvent = null;
  for (const inbox of bob.groupInbox) {
    for (const [vc, m] of Object.entries(inbox.messages || {})) {
      if (Array.isArray(m.rmMembers) && m.rmMembers.includes(bob.id.floID)) {
        removalKey = vc;
        removalEvent = m;
      }
    }
  }
  assert.ok(removalEvent, 'removed member sees the removal event');

  // The removal arrives last, so it must be the last history entry: group
  // records are keyed by the bridge arrival order, not by the sender's clock.
  const bobHistory = await bob.rmMessenger.getChat(gid);
  const lastKey = Object.keys(bobHistory).sort().pop();
  assert.equal(`${gid}|${removalKey}`, lastKey, 'removal event is the last history entry');

  await assert.rejects(
    bob.rmMessenger.sendGroupMessage('should not send', gid),
    (err) => /no longer a member/.test(String(err)),
    'a removed member cannot send into the group'
  );

  await alice.rmMessenger.sendGroupMessage('after removal', gid);
  pump(alice, bob);
  await sleep(120);

  const bobChat = await bob.rmMessenger.getChat(gid);
  assert.ok(
    !Object.values(bobChat).some((m) => m.message === 'after removal'),
    'a removed member cannot read messages encrypted with the new key'
  );

  const aliceChat = await alice.rmMessenger.getChat(gid);
  assert.ok(
    Object.values(aliceChat).some((m) => m.message === 'after removal'),
    'remaining member stores the new message'
  );
});

test('group: record arriving before the group is loaded is buffered, not lost', async () => {
  const owner = createClient('owner');
  const admin = freshId();
  const groupId = freshId();
  const appendixKey = 'appendix key for this first run';
  const groupKey = 'group key for the seeded group';
  const created = Date.now();
  const gid = groupId.floID;

  const groupInfo = {
    groupID: gid,
    pubKey: groupId.pubKey,
    admin: admin.floID,
    name: 'Seeded',
    description: '',
    created,
    members: [owner.id.floID, admin.floID],
    hash: floCrypto.signData(`${gid}|${created}|${admin.floID}`, groupId.privKey)
  };

  // What loadDataFromIDB() would find after a previous session: the local
  // AES key (wrapped to our pubkey) and the group with its eKey wrapped by it.
  owner.idb.seed('appendix', 'AESKey', floCrypto.encryptData(appendixKey, owner.id.pubKey));
  owner.idb.seed('groups', gid, {
    ...groupInfo,
    eKey: Crypto.AES.encrypt(groupKey, appendixKey)
  });

  await connectBridge(owner);

  // The group is in IndexedDB but rmMessenger.init() has not run yet, so the
  // adapter knows no group key.
  const early = {
    v: 1, t: 'group', gid, kind: 'GROUP_MSG',
    id: String(Date.now() * 1000 + 501), ts: Date.now(),
    message: Crypto.AES.encrypt('early message', groupKey)
  };

  owner.socket().receive({
    op: 'record',
    from: admin.floID,
    seq: 0,
    kind: 'message',
    box: { plain: { g: Crypto.AES.encrypt(JSON.stringify(early), groupKey) } },
    pubKey: admin.pubKey
  });

  await waitFor(() => owner.rmp2p.stats.groupBuffered >= 1, 3000, 'record buffered');

  await owner.init();
  await waitFor(() => owner.rmp2p.stats.groupBuffer === 0, 3000, 'buffer drained');

  const stored = await waitForGroupMessage(owner, gid, 'early message');
  assert.equal(stored.sender, admin.floID);
  assert.equal(owner.rmMessenger.groups[gid].eKey, groupKey, 'group key restored from IndexedDB');
});

test('direct: sealed and first-contact records still reach the direct inbox', async () => {
  const alice = createClient('alice');
  const bob = freshId();
  const carol = freshId();

  await connectBridge(alice);
  await alice.init();

  // Sealed MESSAGE (the normal path after a handshake).
  const sealedInner = { t: 'message', id: String(Date.now() * 1000), ts: Date.now(), to: alice.id.floID, payload: 'sealed hi' };
  alice.socket().receive({
    op: 'record',
    from: bob.floID,
    seq: 0,
    kind: 'message',
    box: floCrypto.encryptData(JSON.stringify(sealedInner), alice.id.pubKey),
    pubKey: bob.pubKey
  });

  const direct = await waitForDirectMessage(alice, bob.floID, 'sealed hi');
  assert.equal(direct.floID, bob.floID);
  assert.ok(alice.directInbox.length > 0, 'direct inbox rendered a message');
  assert.ok(alice.rmMessenger.chats[bob.floID] !== undefined, 'chat entered the chat list');

  // First contact: no key yet, explicit plain envelope. Only the addressee may
  // see it, even though anyone replicating the sender's log can read the box.
  const plainInner = { t: 'message', id: String(Date.now() * 1000 + 7), ts: Date.now(), to: carol.floID, payload: 'not for alice' };
  alice.socket().receive({
    op: 'record',
    from: bob.floID,
    seq: 1,
    kind: 'message',
    box: { plain: plainInner },
    pubKey: bob.pubKey
  });

  await sleep(80);
  const carolChat = await alice.rmMessenger.getChat(carol.floID);
  assert.equal(Object.keys(carolChat).length, 0, 'plain envelope for someone else is ignored');
});
