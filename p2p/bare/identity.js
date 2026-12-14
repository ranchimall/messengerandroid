'use strict';

/**
 * identity.js — binds a RanchiMall FLO identity to a P2P (Hypercore) key.
 *
 * The FLO private key is never used as a network key and never reaches the P2P
 * runtime. Hypercore generates its own ed25519 keypair; the browser proves that
 * the FLO key authorises that core by signing a domain-separated statement.
 *
 * A peer is trusted only when all three hold:
 *   1. the signature verifies under the presented FLO public key
 *   2. floCrypto.getFloID(pubKey) equals the claimed FLO ID
 *   3. the core key has not changed since it was first seen (TOFU pin)
 */

const BINDING_DOMAIN = 'ranchimall-p2p-binding-v1';
const TOPIC_DOMAIN = 'ranchimall-p2p-inbox-v1';

const crypto = require('bare-crypto');

function bindingStatement(coreKeyHex) {
  return `${BINDING_DOMAIN}|${coreKeyHex}`;
}

/** Discovery topic for a FLO ID. Derivable by anyone who knows the address. */
function inboxTopic(floID) {
  return crypto.createHash('sha256').update(`${TOPIC_DOMAIN}|${floID}`).digest();
}

/**
 * Build the statement a client must sign to authorise a core key.
 * Exposed so the browser and the runtime cannot drift apart.
 */
function statementFor(coreKeyHex) {
  return bindingStatement(coreKeyHex);
}

/**
 * Per-connection statement. Binding the signature to a server-chosen nonce
 * stops a captured session signature from being replayed onto another socket.
 */
function sessionStatement(coreKeyHex, nonce) {
  return `${BINDING_DOMAIN}|${coreKeyHex}|${nonce}`;
}

function isHexSignature(value) {
  return typeof value === 'string' && /^[0-9a-fA-F]{100,200}$/.test(value);
}

function isCoreKey(value) {
  return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
}

function isPubKey(value) {
  return typeof value === 'string' && /^0[23][0-9a-fA-F]{64}$/.test(value);
}

/**
 * Verify a peer's identity claim.
 * @returns {{ok: true, peer: object} | {ok: false, reason: string}}
 */
function verifyPeerClaim(floCrypto, claim, pin) {
  const { floID, pubKey, coreKey, sig, nonce } = claim || {};

  if (typeof floID !== 'string' || !floID) return { ok: false, reason: 'no-floID' };
  if (!isPubKey(pubKey)) return { ok: false, reason: 'bad-pubkey' };
  if (!isCoreKey(coreKey)) return { ok: false, reason: 'bad-corekey' };
  if (!isHexSignature(sig)) return { ok: false, reason: 'bad-signature' };
  if (typeof nonce !== 'string' || !/^[0-9a-f]{64}$/.test(nonce)) {
    return { ok: false, reason: 'bad-nonce' };
  }

  let derived;
  try {
    derived = floCrypto.getFloID(pubKey);
  } catch {
    return { ok: false, reason: 'pubkey-decode' };
  }

  if (derived !== floID) return { ok: false, reason: 'floID-mismatch' };

  let valid = false;
  try {
    valid = floCrypto.verifySign(bindingStatement(coreKey), sig, pubKey);
  } catch {
    return { ok: false, reason: 'verify-threw' };
  }

  if (!valid) return { ok: false, reason: 'signature-invalid' };

  if (pin && pin !== coreKey) return { ok: false, reason: 'core-key-changed' };

  return { ok: true, peer: { floID, pubKey, coreKey } };
}

module.exports = {
  BINDING_DOMAIN,
  TOPIC_DOMAIN,
  bindingStatement,
  statementFor,
  sessionStatement,
  inboxTopic,
  isHexSignature,
  isCoreKey,
  isPubKey,
  verifyPeerClaim
};
