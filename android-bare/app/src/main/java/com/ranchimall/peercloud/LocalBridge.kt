package com.ranchimall.peercloud

import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.java_websocket.WebSocket
import org.java_websocket.handshake.ClientHandshake
import org.java_websocket.server.WebSocketServer
import org.json.JSONObject
import to.holepunch.bare.kit.Ipc
import java.io.File
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

/**
 * Local WebSocket server for the WebView. It is a dumb transport: browser JSON
 * messages become newline-delimited IPC lines for the Bare bridge, and Bare's
 * JSON lines are fanned out to connected WebView tabs.
 *
 * It also watches engine records for a local "new message" notification. The
 * record itself is opaque/sealed here; only the sender and kind are inspected.
 */
class LocalBridge(
    private val ipc: Ipc,
    private val scope: CoroutineScope,
    private val onMessage: ((String) -> Unit)? = null,
    private val outboxFile: File? = null
) {

    private val clients = ConcurrentHashMap.newKeySet<WebSocket>()
    private val input = StringBuilder()
    private var selfFloID: String? = null

    // Records that arrive while no WebView is connected: the activity is
    // closed, the app is starting, or the page is reloading. The engine marks
    // such a record seen and will never emit it again, so without this outbox
    // the message would exist only as a notification and the conversation
    // would open empty. Replayed records are delivered without notifying.
    private val pending = ArrayDeque<String>()
    private val pendingLock = Any()

    @Volatile
    private var server: WebSocketServer? = null

    @Volatile
    private var bindAttempts = 0

    private fun newServer() = object : WebSocketServer(InetSocketAddress("127.0.0.1", PORT)) {
        override fun onOpen(conn: WebSocket, handshake: ClientHandshake) {
            synchronized(pendingLock) {
                clients.add(conn)
                replayPending(conn)
            }
            Log.i(TAG, "client connected")
        }

        override fun onClose(conn: WebSocket, code: Int, reason: String, remote: Boolean) {
            clients.remove(conn)
            writeToBare("{\"op\":\"disconnect\"}")
        }

        override fun onMessage(conn: WebSocket, message: String) {
            writeToBare(message)
        }

        override fun onError(conn: WebSocket?, ex: Exception) {
            // A failed bind is reported with a null connection and happens on
            // the server thread, so this is the only place it surfaces. The old
            // socket can linger briefly (that used to kill messaging for the
            // whole app run), so recreate the server and try again.
            if (conn == null && ex is java.net.BindException) {
                Log.w(TAG, "bind failed (attempt ${bindAttempts + 1}), retrying", ex)
                scheduleRebind()
                return
            }
            Log.e(TAG, "websocket error", ex)
        }

        override fun onStart() {
            bindAttempts = 0
            Log.i(TAG, "listening on ws://127.0.0.1:$PORT")
        }
    }

    private fun scheduleRebind() {
        if (bindAttempts >= MAX_BIND_ATTEMPTS) {
            Log.e(TAG, "giving up on ws://127.0.0.1:$PORT after $bindAttempts attempts")
            return
        }

        bindAttempts++

        scope.launch {
            delay(500L * bindAttempts)
            if (server != null) startServer()
        }
    }

    private fun startServer() {
        stopServer()

        val next = newServer()
        // Without SO_REUSEADDR a socket left in TIME_WAIT by the previous
        // process (or a previous run of this one) makes the bind fail.
        next.setReuseAddr(true)
        server = next

        try {
            next.start()
        } catch (t: Throwable) {
            Log.e(TAG, "could not start websocket server", t)
            scheduleRebind()
        }
    }

    private fun stopServer() {
        val current = server ?: return
        server = null
        try {
            current.stop()
        } catch (_: Throwable) {
            // best effort
        }
    }

    private fun writeToBare(message: String) {
        scope.launch {
            try {
                ipc.write((message + "\n").encodeToByteArray())
            } catch (t: Throwable) {
                Log.e(TAG, "ipc write failed", t)
            }
        }
    }

    fun feed(data: ByteArray) {
        synchronized(input) {
            input.append(data.decodeToString())

            while (true) {
                val index = input.indexOf("\n")
                if (index < 0) break

                val line = input.substring(0, index)
                input.delete(0, index + 1)
                if (line.isBlank()) continue

                inspect(line)
                val isRecord = line.contains("\"op\":\"record\"")

                synchronized(pendingLock) {
                    if (isRecord && clients.isEmpty()) {
                        queueLocked(line)
                    } else {
                        var delivered = 0
                        for (client in clients) {
                            try {
                                client.send(line)
                                delivered++
                            } catch (t: Throwable) {
                                Log.e(TAG, "ws send failed", t)
                            }
                        }
                        if (isRecord && delivered == 0) queueLocked(line)
                    }
                }
            }
        }
    }

    private fun queueLocked(line: String) {
        pending.addLast(line)
        while (pending.size > MAX_PENDING) pending.removeFirst()
        persistPendingLocked()
    }

    private fun replayPending(conn: WebSocket) {
        if (pending.isEmpty()) return
        val lines = pending.toList()
        pending.clear()
        var sent = 0
        for (line in lines) {
            try {
                conn.send(line)
                sent++
            } catch (t: Throwable) {
                Log.e(TAG, "could not replay pending record", t)
                break
            }
        }
        if (sent < lines.size) {
            for (i in sent until lines.size) pending.addLast(lines[i])
        }
        persistPendingLocked()
        Log.i(TAG, "replayed $sent pending record(s)")
    }

    private fun loadPending() {
        val file = outboxFile ?: return
        try {
            if (!file.exists()) return
            val lines = file.readLines().filter { it.isNotBlank() }
            synchronized(pendingLock) {
                pending.clear()
                for (line in lines.takeLast(MAX_PENDING)) pending.addLast(line)
            }
            Log.i(TAG, "restored ${pending.size} pending record(s)")
        } catch (t: Throwable) {
            Log.w(TAG, "could not restore pending records", t)
        }
    }

    private fun persistPendingLocked() {
        val file = outboxFile ?: return
        try {
            if (pending.isEmpty()) {
                if (file.exists()) file.delete()
            } else {
                file.writeText(pending.joinToString("\n"))
            }
        } catch (t: Throwable) {
            Log.e(TAG, "could not persist pending records", t)
        }
    }

    /**
     * Only the ordinary chat record ("MESSAGE") from another identity creates a
     * system notification. Control records, receipts, group membership and the
     * user's own echo stay silent.
     */
    private fun inspect(line: String) {
        val obj = try {
            JSONObject(line)
        } catch (_: Throwable) {
            return
        }

        when (obj.optString("op")) {
            "ready" -> selfFloID = obj.optString("floID").ifBlank { null }
            "record" -> {
                val kind = obj.optString("kind")
                val from = obj.optString("from")
                if (kind.equals("message", ignoreCase = true) && from.isNotEmpty() && from != selfFloID) {
                    onMessage?.invoke(from)
                }
            }
        }
    }

    fun start() {
        loadPending()
        startServer()
    }

    fun stop() {
        stopServer()
    }

    companion object {
        private const val TAG = "PeercloudBridge"
        private const val MAX_BIND_ATTEMPTS = 10
        private const val MAX_PENDING = 500
        const val PORT = 8787
    }
}
