'use strict';

/**
 * engine-group-test.js — proves the engine itself carries group records.
 *
 * Two real engines (Hypercore + Corestore + Protomux) are connected over a
 * NoiseSecretStream pair — the same stream type Hyperswarm hands the engine —
 * with no DHT and no network. This covers the pieces the browser test cannot:
 * append, replication, authentication and opaque forwarding of the envelope the
 * adapter writes for a group.
 *
 * Run with: npm run test:engine-group
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Duplex } = require('node:stream');

const SecretStream = require('@hyperswarm/secret-stream');

const { P2PEngine } = require('../engine');
const { loadFloCrypto } = require('../flo-lib');
const { inboxTopic } = require('../identity');

const floCrypto = loadFloCrypto();

function rawPair() {
  const a = new Duplex({
    read() {},
    write(chunk, enc, cb) { b.push(chunk); cb(); },
    final(cb) { b.push(null); cb(); }
  });
  const b = new Duplex({
    read() {},
    write(chunk, enc, cb) { a.push(chunk); cb(); },
    final(cb) { a.push(null); cb(); }
  });

  a.on('finish', () => { try { b.push(null); } catch { /* closed */ } });
  b.on('finish', () => { try { a.push(null); } catch { /* closed */ } });
  return [a, b];
}

function noisePair() {
  const [a, b] = rawPair();
  return [new SecretStream(true, a), new SecretStream(false, b)];
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(predicate, timeout = 4000, label = 'condition') {
  const started = Date.now();
  for (;;) {
    const value = predicate();
    if (value) return value;
    if (Date.now() - started > timeout) throw new Error(`timed out waiting for ${label}`);
    await sleep(10);
  }
}

function makeEngine(id, dir) {
  return new P2PEngine({ floID: id.floID, pubKey: id.pubKey, dataDir: dir });
}

test('engine: group envelope replicates between two authenticated peers', async () => {
  const ids = [floCrypto.generateNewID(), floCrypto.generateNewID()];
  const dirs = ids.map(() => fs.mkdtempSync(path.join(os.tmpdir(), 'rm-group-engine-')));

  const alice = makeEngine(ids[0], dirs[0]);
  const bob = makeEngine(ids[1], dirs[1]);

  const received = [];
  bob.on('record', (r) => received.push(r));

  try {
    await alice.start();
    await bob.start();

    // No DHT in this test: the engines are "online" and the streams are
    // attached directly, exactly as Hyperswarm would after discovery.
    alice.online = true;
    bob.online = true;
    alice.bindingSig = floCrypto.signData(alice.bindingStatement(), ids[0].privKey);
    bob.bindingSig = floCrypto.signData(bob.bindingStatement(), ids[1].privKey);

    const [streamA, streamB] = noisePair();
    alice.attachConnection(streamA);
    bob.attachConnection(streamB);

    await waitFor(() => alice.peers.size === 1 && bob.peers.size === 1, 6000, 'mutual authentication');

    assert.equal(bob.peers.get(ids[0].floID).pubKey, ids[0].pubKey, 'peer pubkey verified');

    const groupID = floCrypto.generateNewID().floID;
    const box = { plain: { g: 'b64:AES-envelope-only-members-can-open' } };

    await alice.send(groupID, box);

    await waitFor(() => received.length === 1, 4000, 'group record replicated');
    const record = received[0];

    assert.equal(record.from, ids[0].floID);
    assert.equal(record.kind, 'message');
    assert.equal(record.plaintext, true);
    assert.deepEqual(record.box, box, 'engine forwards the envelope untouched');
    assert.equal(record.pubKey, ids[0].pubKey, 'sender pubkey travels with the record');

    // The engine must not have learned (or written) who the record is for.
    const history = await alice.history(10);
    assert.equal(history.length, 1);
    assert.ok(!JSON.stringify(history[0]).includes(groupID), 'group ID is not in the log');

    // A restart must not re-deliver the same record: the seen-set is on disk.
    await alice.close();
    await bob.close();

    const aliceAgain = makeEngine(ids[0], dirs[0]);
    const bobAgain = makeEngine(ids[1], dirs[1]);
    const replayed = [];
    bobAgain.on('record', (r) => replayed.push(r));

    await aliceAgain.start();
    await bobAgain.start();
    aliceAgain.online = true;
    bobAgain.online = true;
    aliceAgain.bindingSig = floCrypto.signData(aliceAgain.bindingStatement(), ids[0].privKey);
    bobAgain.bindingSig = floCrypto.signData(bobAgain.bindingStatement(), ids[1].privKey);

    const [streamA2, streamB2] = noisePair();
    aliceAgain.attachConnection(streamA2);
    bobAgain.attachConnection(streamB2);

    await waitFor(() => aliceAgain.peers.size === 1 && bobAgain.peers.size === 1, 6000, 'reconnect');
    await sleep(300);

    assert.equal(replayed.length, 0, 'the persisted seen-set stops redelivery after restart');
    assert.equal((await aliceAgain.history(10)).length, 1, 'the record is still in the log');

    await aliceAgain.close();
    await bobAgain.close();
  } finally {
    for (const dir of dirs) fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('engine: a group ID is a valid discovery topic', async () => {
  const id = floCrypto.generateNewID();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rm-group-topic-'));
  const engine = makeEngine(id, dir);

  try {
    await engine.start();

    const joined = [];
    engine.swarm = {
      join(topic) {
        joined.push(topic.toString('hex'));
        return { flushed: () => Promise.resolve() };
      }
    };

    const groupID = floCrypto.generateNewID().floID;
    await engine.joinPeer(groupID);

    assert.equal(joined.length, 1);
    assert.equal(joined[0], inboxTopic(groupID).toString('hex'));

    // Idempotent: joining twice must not announce twice.
    await engine.joinPeer(groupID);
    assert.equal(joined.length, 1);
  } finally {
    await engine.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
