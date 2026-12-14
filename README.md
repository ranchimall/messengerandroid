# Peercloud Android app

Peercloud is the Android messenger behind RanchiMall Messenger. It loads the
existing web UI in a WebView and runs the P2P engine on Bare, so two phones can
talk to each other without a server. Identity and message signing use FLO.

This tree is the app-only baseline, from before the wallet work. The wallet is
being developed separately 
## What works

- FLO sign-in and on-device P2P identity.
- Direct messages and groups over Hyperswarm/Hypercore.
- The full messenger UI, running from local assets.
- Background message notifications. Tapping one opens the sender's conversation.
- Messages that arrive while the app is closed are queued to disk and replayed
  when the WebView reconnects, so the chat isn't empty when you open it.
- The desktop web UI can run the same engine and act as the second peer for
  testing.

## How it fits together

```
MainActivity
  └─ WebView: assets/app/index.html?p2p=1
       └─ messenger-adapter.js
            │ ws://127.0.0.1:8787
            ▼
       LocalBridge.kt
            │ JSON lines over Bare IPC
            ▼
       BareService.kt
            └─ Bare worklet: p2p/bare/bridge.js
                 ├─ FLO sandbox
                 ├─ P2P engine
                 └─ Corestore / Hyperswarm / Hypercore
```

The adapter authenticates with the bridge using the FLO key, then sends and
receives sealed message records. Chat history and account data live in the
WebView's IndexedDB; P2P logs live under the app's private `mesh-data/<FLO ID>`.

## Build

You need:

- Node.js 20+ and npm
- JDK 17
- Android SDK platform 36 and build-tools
- Android NDK 27.3 (or set `ANDROID_NDK_HOME`)
- An arm64 Android device for testing

Install dependencies:

```bash
cd p2p
npm ci

cd ../android-bare
npm install --prefix tools --no-save bare-pack bare-link
```

Point Gradle at your SDK by creating `android-bare/local.properties`:

```properties
sdk.dir=/path/to/Android/Sdk
```

If the NDK isn't in the default location, set it:

```bash
export ANDROID_NDK_HOME=/path/to/Android/Sdk/ndk/27.3.13750724
```

Then build:

```bash
cd android-bare
./scripts/build-bare.sh
```

The script packs `p2p/bare/bridge.js` into `app/src/main/assets/app.bundle`,
links the native Bare addons, copies `libc++_shared.so` from the NDK, and runs
`./gradlew assembleDebug`.

The debug APK is at:

```
android-bare/app/build/outputs/apk/debug/app-debug.apk
```

Install and start it:

```bash
adb install -r android-bare/app/build/outputs/apk/debug/app-debug.apk
adb shell am start -n com.ranchimall.peercloud/.MainActivity
adb logcat -s PeercloudBare PeercloudBridge
```

For a release build:

```bash
cd android-bare
./gradlew assembleRelease
```

That APK is unsigned because the signing key isn't in the repo. Sign it with
your own keystore before installing:

```bash
apksigner sign \
  --ks /path/to/your.jks \
  --ks-key-alias your-alias \
  --out app-release-signed.apk \
  app-release-unsigned.apk
```

## Current limitations

- Multi-device direct/group testing is still the next thing to validate.
- The relay exists but isn't configured for the Android client; both peers need
  to be online for direct P2P.
- A public hosted website can't join Hyperswarm directly. It needs a server-side
  gateway or a local companion.
- Only arm64 is built.
- Some UI scripts are loaded from CDNs on first run, so the phone needs network.
- The old `android/` nodejs-mobile app is a frozen spike. It doesn't work and
  shouldn't be installed.

## Where things live

```
app/                         Messenger UI (HTML, scripts, CSS, assets)
p2p/                         Desktop engine, bridge, server, relay, tests
p2p/engine.js                Desktop P2P engine
p2p/bridge-server.js         Desktop WebSocket bridge
p2p/serve.js                 Desktop static server
p2p/bare/bridge.js           Bare worklet entry used by Android
p2p/bare/engine.js           Bare port of the engine
p2p/bare/flo-lib-bare.js     FLO sandbox for Bare
android-bare/                Android app (Kotlin + WebView + Bare Kit)
android-bare/app/src/main/   Kotlin sources, WebView assets, resources
android-bare/scripts/        Bare pack/link + Gradle build script
android/                     Frozen Node spike (do not use)
deploy/                      Relay systemd unit
tools/                       Small desktop build helper
```

## Running the desktop side

```bash
cd p2p
npm install
npm test
node start.js
```

This starts the local bridge and web UI, useful for testing the phone against a
desktop peer.
