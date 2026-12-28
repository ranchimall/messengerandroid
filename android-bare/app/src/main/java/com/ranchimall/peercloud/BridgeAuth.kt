package com.ranchimall.peercloud

import java.security.SecureRandom

/** Secret shared by the app's own WebView and the local WebSocket server. */
object BridgeAuth {
    val token: String by lazy {
        val bytes = ByteArray(32)
        SecureRandom().nextBytes(bytes)
        bytes.joinToString("") { "%02x".format(it) }
    }
}
