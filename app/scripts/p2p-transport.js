/* global floGlobals */
/**
 * p2p-transport.js — replaces floCloudAPI.js in P2P-only mode.
 *
 * It exposes the same surface the rest of the app reads, so nothing else has to
 * change, but there is no supernode connection of any kind:
 *
 *   - nodes / SNStorageID / SNStorageName : empty, so canConnectToCloud() sees
 *     no supernodes and never opens a socket
 *   - init / user                        : no-ops
 *   - sendApplicationData / requestApplicationData / closeRequest
 *                                        : the same calls messenger.js makes.
 *                                          The P2P adapter (injected by
 *                                          p2p/serve.js) intercepts direct
 *                                          messages, group messages and the
 *                                          group-control records; anything else
 *                                          is refused with a clear error instead
 *                                          of silently going to a cloud that no
 *                                          longer exists
 *
 * Consequence: mail, pipeline, multisig and requests have no transport in this
 * mode. They fail loudly rather than pretending to work.
 */
(function () {
  'use strict';

  const DISABLED = 'cloud transport removed (P2P-only build)';

  const transport = {
    // Nothing to connect to.
    nodes: {},
    SNStorageID: '',
    SNStorageName: '',

    init() {
      return Promise.resolve('P2P-only: no supernodes');
    },

    user() {
      return undefined;
    },

    util: {
      decodeMessage: (m) => m,
      encodeMessage: (m) => m
    },

    sendApplicationData() {
      // The adapter replaces this for direct messages and group records.
      // Reaching here means an unmigrated feature (mail, pipeline, multisig,
      // requests) tried to use the cloud.
      return Promise.reject(DISABLED);
    },

    requestApplicationData(type, options = {}) {
      // A live-subscription registration (pipeline inbox). The P2P adapter
      // serves the direct and group inboxes itself; anything still arriving
      // here is an unmigrated feature, which cannot work without a cloud.
      // Return an id and stay silent rather than rejecting: a throw here
      // happens during startup, before the app has finished initialising.
      if (options.callback instanceof Function) {
        console.warn('[p2p] inbox registration ignored — no cloud transport');
        return Promise.resolve('p2p:no-cloud');
      }

      return Promise.reject(DISABLED);
    },

    closeRequest() {
      return Promise.resolve('nothing to close');
    }
  };

  window.floCloudAPI = transport;
})();
