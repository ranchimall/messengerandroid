# Peercloud — architecture, stack and Android app

Peercloud is the P2P version of the RanchiMall Messenger: direct messages and
groups without the original supernode. Identity is FLO; discovery, transport,
replication and storage are Holepunch components.

The Android build is branded **RanchiMall Messenger** (package
`com.ranchimall.peercloud`); Peercloud is the project/codebase name.

This document covers:

1. **What the app uses** and where each piece runs.
2. **How the Android app works end-to-end** (UI → bridge → Bare engine).
3. **How to build, install and test it.**
4. **Holepunch stack alignment** and current limitations.

## Status

| Target | State |
|---|---|
| Desktop (browser UI + Node runtime) | Working; group/direct engine tests pass 6/6 |
| Relay (VPS storage peer) | Implemented (`p2p/relay.js` + systemd); deployment optional |
| Android — **RanchiMall Messenger** (Bare Kit 3) | **Working**: real messenger UI, FLO sign-in, Kotlin local WS bridge, Bare engine online on-device |
| Android — **serverless wallet** | **Working**: Autobase issuer/holder wallets, admin direct funding, public token lookup by FLO ID, no holder request/approval step |
| Android app ↔ local desktop website | Same protocol/stack; the local site runs the Node engine and can act as the second peer |
| Android direct/group multi-device testing | Next validation step |
| Public hosted website (no local install) | Not implemented; needs a server-side gateway |

This repository contains the working Bare Android app. The older
nodejs-mobile Android spike is not included.

## The Holepunch stack we use

| Layer | Technology | Where it runs |
|---|---|---|
| Messenger UI | Vanilla JS + uhtml, IndexedDB, WebSocket, FLO wallet/crypto | Desktop browser / Android WebView |
| Static app server | Node `http` (`p2p/serve.js`) injecting the adapter | Desktop |
| UI ↔ P2P bridge | WebSocket JSON | Desktop: Node `ws` (`p2p/bridge-server.js`)<br>Android: Kotlin `LocalBridge` + Bare IPC (`p2p/bare/bridge.js`) |
| P2P engine | **Hyperswarm, Hypercore, Corestore, Protomux, UDX** | Desktop: Node<br>Android: **Bare** |
| Native addons | `udx-native`, `sodium-native`, `rocksdb-native`, `fs-native-extensions`, `quickbit-native`, `simdle-native` | Desktop: `.node`<br>Android: `.bare` linked into `jniLibs` |
| Encoding/helpers | `compact-encoding`, `b4a` | Both |
| Identity | FLO keypair, signed binding statement | UI + engine |
| FLO verification | App's own `lib.js` + `floCrypto.js` in a sandbox | Desktop: Node `vm` (`p2p/flo-lib.js`)<br>Android: Bare sandbox (`p2p/bare/flo-lib-bare.js`) |
| Group crypto | Per-group AES `eKey`, key rotation on removal | UI + engine |
| Relay | Node storage peer (`p2p/relay.js`), systemd | VPS |
| Android shell | Kotlin `MainActivity`, `BareService`, `LocalBridge`, WebView | Android |
| Android runtime | **Bare 1.38.0 + Bare Kit 3 Kotlin binding** | Android |
| Build | npm, Gradle, `bare-pack`, `bare-link` | Dev machine |

### Versions in the current tree

- P2P: `hyperswarm@4.17.2`, `hypercore@11.39.6`, `corestore@7.16.1`,
  `protomux@3.13.0`, `compact-encoding@3.5.2`, `ws@8.22.1`
- Native: `udx-native@1.22.0`, `sodium-native@5.2.0`, `rocksdb-native@3.19.3`,
  `fs-native-extensions@1.5.3`, `quickbit-native@2.4.9`, `simdle-native@1.3.10`
- Android app: Bare Kit Kotlin `v0.2.7`, Bare `1.38.0`, Kotlin `2.4.0`,
  AGP `8.13.0`, Gradle `8.14.3`, compileSdk 36, minSdk 29, targetSdk 35,
  NDK 27.3, Java-WebSocket `1.6.0`, coroutines `1.10.2`
- Android build: `bare-pack@3.2.1`, `bare-link@4.5.0`,
  `libc++_shared.so` from NDK 27.3
- Frozen Node spike: Kotlin 2.0.21, AGP 8.7.3, Gradle 8.9, nodejs-mobile 18.20.4

## Holepunch alignment

| Component | Used? | Notes |
|---|---|---|
| Hyperswarm (DHT + NAT traversal) | ✅ | Topic `sha256("ranchimall-p2p-inbox-v1|<floID or groupID>")` |
| Hypercore | ✅ | Append-only identity log; records replicate |
| Corestore | ✅ | Desktop `p2p/mesh-data/<FLO ID>`; Android app-private `files/mesh-data/<FLO ID>` |
| Protomux | ✅ | Channel multiplexing in the engine |
| UDX (`udx-native`) | ✅ | Reliable UDP under Hyperswarm |
| sodium-native | ✅ | Crypto primitives |
| RocksDB (`rocksdb-native`) | ✅ | Desktop `.node`, Android `.bare` |
| compact-encoding / b4a | ✅ | Wire and byte helpers |
| Bare runtime | ✅ Android | Android app fully on Bare |
| Bare Kit 3 | ✅ Android | Kotlin embedding of the worklet |
| Node.js | ✅ desktop only | Runs the same Holepunch libraries; optional future Bare/Pear desktop migration |
| Hyperdrive / Hyperbee | — | Not needed; plain Hypercore logs suffice |
| Pear | — | Bare Kit is the embedding route |

**Answer:** the discovery, transport, replication, storage and crypto layers are
Holepunch; the Android app now also runs on the Holepunch runtime (Bare). The
desktop app still uses Node.js, which is compatible with the same libraries.

## How the Android app works

```
┌──────────────────────────── Android app ────────────────────────────┐
│ MainActivity                                                         │
│   └─ WebView: file:///android_asset/app/index.html?p2p=1             │
│        └─ messenger-adapter.js  (injected <script>)                   │
│             │ ws://127.0.0.1:8787                                     │
│             ▼                                                         │
│ LocalBridge (Kotlin, Java-WebSocket)                                  │
│   └─ newline-delimited JSON over Bare.IPC                             │
│        ▼                                                              │
│ BareService (foreground service)                                      │
│   └─ Bare Kit 3 Worklet: app.bundle → p2p/bare/bridge.js              │
│        ├─ FLO sandbox: lib.js + floCrypto.js                          │
│        ├─ P2PEngine (Bare port of p2p/engine.js)                      │
│        └─ Corestore / Hyperswarm / Hyperscore .bare addons            │
│             └─ app-private files/mesh-data/<FLO ID>                   │
└───────────────────────────────────────────────────────────────────────┘
```

### End-to-end flow

1. **Launch.** `MainActivity` starts `BareService` and loads the existing app
   from `android-bare/app/src/main/assets/app/` in the WebView. The app copy has
   one extra script tag:
   `<script src="messenger-adapter.js" data-port="8787"></script>`.
2. **Worklet.** `BareService` starts `LocalBridge`, then a Bare Kit `Worklet`
   with `app.bundle` (the bridge bundle) and passes `filesDir` as
   `Bare.argv[0]`.
3. **Adapter.** `messenger-adapter.js` installs the transport shims, detects the
   FLO identity, connects to `ws://127.0.0.1:8787`, and speaks the same JSON
   protocol the desktop app uses.
4. **Handshake.**
   - adapter → `{op:'hello', floID, pubKey}`
   - Kotlin forwards the line over IPC to `p2p/bare/bridge.js`.
   - bridge creates/reuses the `P2PEngine`, starts it, returns a challenge
     (`coreKey`, `nonce`, session statement, binding statement).
   - adapter signs the session + binding; sends `{op:'authorize', sessionSig, sig}`.
   - bridge verifies both with the FLO sandbox, calls `engine.bind(sig)`, and
     replies `{op:'ready', floID, coreKey}`.
5. **Online.** `engine.bind()` joins the identity topic; Hyperswarm/UDX
   connect to peers; `{op:'online'}` is emitted.
6. **Chat.**
   - The UI seals direct messages to the recipient FLO key and group records to
     the group `eKey`, then sends `{op:'send', to, box, clientId}`.
   - Bridge calls `engine.send(...)`; the engine appends to Hypercore and
     broadcasts `record`/`sent` events.
   - Incoming records are forwarded to the adapter, which decrypts, stores in
     IndexedDB, and updates the UI.
   - History/read/ack use `history`, `read`, `ack` ops.
7. **Persistence.** Browser data (chats, groups, keys, settings) is in the
   WebView's IndexedDB; P2P logs are in app-private `mesh-data/<FLO ID>`.

### Bridge protocol

| Client → bridge | Purpose |
|---|---|
| `hello` | Claim FLO identity + pubkey; start/reuse engine; get challenge |
| `authorize` | Session signature + binding signature; engine goes online |
| `join` | Join peer topics for listed FLO IDs |
| `send` | Send a sealed direct/group box |
| `ack` / `read` | Append ack/read record |
| `history` | Fetch stored entries |
| `diag` | Engine/peer/bootstrapping diagnostics |
| `ping` | Liveness |

| Bridge → client | Purpose |
|---|---|
| `challenge` | coreKey, nonce, session/binding statements |
| `ready` | Authenticated; engine online |
| `record` | Replicated opaque box with arrival order |
| `sent` | Own send echoed with `clientId` |
| `peer` | Peer connected/disconnected + pubkey |
| `error` | Operation error |

### FLO verification under Bare

`p2p/bare/flo-lib-bare.js` runs the app's own `lib.js` + `floCrypto.js` in an
explicit sandbox (`with (sandbox)`), with `module`/`exports` explicitly
undefined, a browser-like `navigator`/`screen`/`window`, and `require('crypto')`
mapped to `bare-crypto`. This produces the same `floCrypto` used in the UI:
`generateNewID`, `signData`, `verifySign`, `getFloID`. The `flo-src.js` module is
generated from the two app scripts.

### Native addons

`bare-pack --linked --host android-arm64` produces `app.bundle`; `bare-link`
produces the linked `.bare` addons; the build copies them into
`app/src/main/jniLibs/arm64-v8a/` along with `libc++_shared.so` from the NDK.
Bare Kit loads the worklet; the addons resolve Bare symbols through the system
linker. This is how the same RocksDB/UDX/sodium modules run on Android — the
Node build of `rocksdb-native` simply does not exist for Android.

## Build and run the Android app

Prerequisites: Android SDK **platform 36** (and build-tools 36), NDK 27.3+,
JDK 17, Node 18+, a connected arm64 Android 10+ device.

```bash
cd android-bare
npm install --prefix tools          # bare-pack 3.2.1 + bare-link 4.5.0
./scripts/build-bare.sh            # defaults to p2p/bare/bridge.js
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb shell am start -n com.ranchimall.peercloud/.MainActivity
adb logcat -s PeercloudBare PeercloudBridge
```

The build script:

1. `bare-pack --linked --host android-arm64` from the `p2p` base, so the
   `node_modules` tree is embedded correctly.
2. `bare-link --host android-arm64`; moves the per-host libs into the ABI folder.
3. copies `libc++_shared.so` from the NDK.
4. runs `./gradlew assembleDebug`.

Build artifacts (`app.bundle`, `jniLibs`, `build/`, APKs) are generated and are
not committed. For a release build, create your own `keystore.properties` and
keystore; signing keys are never included in this repository.

## What works now

- Full messenger UI in a WebView, loaded from local assets.
- Adapter installed and connected to the local bridge (`[p2p] adapter ready`).
- FLO sign-in; identity detected; engine challenge/authorize/bind; **engine
  ready + online** on-device (Bare 1.38.0).
- `[p2p] P2P transport active` for the FLO identity; direct/group engine paths
  in place.
- Local desktop website runs the same UI with a local Node engine; it can act as
  the other peer for app ↔ website chat.
- Desktop engine tests 6/6 (groups, removal, rotation, ordering, direct).
- Serverless Autobase wallet: per-wallet ledgers, issuer direct funding,
  holder send/receive, public token lookup for any FLO ID, and automatic
  holder discovery when credits arrive.
- Wallet cores replicate over Hyperswarm like chat. Transport keys are
  exchanged over the authenticated messenger connection so the Autobase can
  dial peers directly across networks; a relay is still recommended behind
  symmetric NAT/CGNAT.

## Not done yet / limitations

- **Direct/group multi-device validation** with the exact current APK is the next
  test gate (desktop website or second Android).
- **Relay**: implemented but not deployed/configured for the Android client;
  both peers must be online for direct P2P. This applies to chat and to the
  wallet's Autobase replication.
- **Background/notifications**: local per-message notifications are implemented
  in the foreground service, and tapping one opens that sender's conversation
  (`BareService` puts the sender FLO ID in the intent; `MainActivity` routes the
  WebView to `#/chat_page/messages?address=<FLO ID>`, both on cold start and via
  `onNewIntent`). Verified on-device with a real DHT message. The WebView JS may
  still pause, and remote/offline push needs headless-client or relay/FCM work.
- **Public website**: a plain hosted page cannot join Hyperswarm. A public
  "open a URL and chat" product needs a server-side gateway (Node engine + WSS)
  or a local companion agent. The current website is the local desktop app.
- **Debug build**: arm64 only, debug signing; uninstall any older Peercloud
  (same package) before installing. Release signing keys are not committed.
- External UI scripts are loaded from CDNs at first run; the phone needs network.

## App ↔ website

**Local website (works today):**

```bash
cd p2p
node start.js --no-open
# open http://127.0.0.1:8090/?p2p=1
```

This is the same messenger UI with a local Node engine. Sign in with a second
FLO identity, add the phone's FLO address, add the website's address on the
phone, and chat. Both engines (Node desktop + Bare Android) use the same
Hyperswarm/Hypercore protocol.

**Public website:** needs a server-side gateway; not part of the current app.

## Repository map

| Path | Contents |
|---|---|
| `app/` | Messenger UI (`index.html`, scripts, css, assets) |
| `p2p/` | Desktop P2P engine, bridge, app server, adapter, relay |
| `p2p/engine.js` | Desktop P2PEngine (Hyperswarm/Hypercore/Corestore/Protomux) |
| `p2p/bridge-server.js` | Desktop WebSocket bridge + auth + engine lifecycle |
| `p2p/serve.js` | Desktop static app server + adapter injection |
| `p2p/flo-lib.js` | Desktop FLO loader (Node `vm`) |
| `p2p/bare/engine.js` | Bare port of the engine |
| `p2p/bare/identity.js` | Bare identity/topic helpers |
| `p2p/bare/flo-lib-bare.js` | Bare FLO sandbox loader |
| `p2p/bare/flo-src.js` | Generated embedded app `lib.js` + `floCrypto.js` |
| `p2p/bare/bridge.js` | Bare worklet bridge over `Bare.IPC` (the Android bundle entry) |
| `p2p/ledger/` | Autobase ledger and deterministic wallet engine |
| `android-bare/` | **Working Android app**: Kotlin/WebView/Bare Kit 3 |
| `android-bare/app/src/main/java/.../MainActivity.kt` | WebView shell |
| `android-bare/app/src/main/java/.../BareService.kt` | Foreground worklet service |
| `android-bare/app/src/main/java/.../LocalBridge.kt` | Kotlin WebSocket ↔ IPC proxy |
| `android-bare/app/src/main/assets/app/` | Copy of the messenger UI with adapter tag |
| `android-bare/scripts/build-bare.sh` | Pack + link + STL + Gradle build |
| `tools/` | Desktop build helper |

## Running the desktop app

```bash
cd p2p
npm install
node start.js     # bridge + app server; opens the browser
```

## Why the Node Android spike was abandoned

`rocksdb-native` publishes **only `.bare`** for Android; its package explicitly
excludes Android Node `.node` prebuilds. The Node app therefore fails with
`ERR_DLOPEN_FAILED`, exits, and restarts — the open/close loop. The `.bare`
prebuilds for every native dependency confirm Bare is the mobile runtime.
