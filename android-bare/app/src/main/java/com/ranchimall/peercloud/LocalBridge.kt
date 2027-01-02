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
    private val outboxFile: File? = null,
    private val credentials: CredentialStore? = null,
    private val onBareReady: (() -> Unit)? = null,
    private val onMessage: ((String) -> Unit)? = null
) {

    private val clients = ConcurrentHashMap.newKeySet<WebSocket>()
    private val input = StringBuilder()
    @Volatile
    private var selfFloID: String? = null
    @Volatile
    private var selfAdmin: Boolean = false

    // Records that arrive while no WebView is connected: the activity is
    // closed, the app is starting, or the page is reloading. The engine marks
    // such a record seen and will never emit it again, so without this outbox
    // the message would exist only as a notification and the conversation
    // would open empty. Replayed records are delivered without notifying.
    private val pending = ArrayDeque<String>()
    private val pendingLock = Any()

    // Mirrors of the session data so the host can persist it for restarts.
    private var storedKey: String? = null
    private var storedGroups: JSONObject? = null

    @Volatile
    private var server: WebSocketServer? = null

    @Volatile
    private var bindAttempts = 0

    private fun newServer() = object : WebSocketServer(InetSocketAddress("127.0.0.1", PORT)) {
        override fun onOpen(conn: WebSocket, handshake: ClientHandshake) {
            if (handshake.resourceDescriptor != "/?t=${BridgeAuth.token}") {
                Log.w(TAG, "rejected unauthenticated client")
                AuditLog.append("bridge-client-rejected", JSONObject().put("reason", "unauthorized"))
                conn.close(1008, "unauthorized")
                return
            }
            synchronized(pendingLock) {
                clients.add(conn)
                replayPending(conn)
            }
            Log.i(TAG, "client connected")
            AuditLog.append("bridge-client-connected")
        }

        override fun onClose(conn: WebSocket, code: Int, reason: String, remote: Boolean) {
            if (!clients.remove(conn)) return
            AuditLog.append("bridge-client-closed", JSONObject().put("closeCode", code).put("remote", remote))
            if (clients.isNotEmpty()) return
            // Do NOT tear the Bare session down here. Closing the activity
            // destroys the WebView and closes this socket, but the foreground
            // service must keep the engine and the registered key alive to
            // post notifications while the app is closed. `page-closed` drops
            // the write authorization; sign-out sends an explicit `logout`.
            writeToBare("{\"op\":\"page-closed\"}")
        }

        override fun onMessage(conn: WebSocket, message: String) {
            if (conn !in clients) return
            if (handleClientMessage(message)) return
            writeToBare(message)
        }

        override fun onError(conn: WebSocket?, ex: Exception) {
            // A failed bind is reported with a null connection and happens on
            // the server thread, so this is the only place it surfaces. The old
            // socket can linger briefly (that used to kill messaging for the
            // whole app run), so recreate the server and try again.
            if (conn == null && ex is java.net.BindException) {
                Log.w(TAG, "bind failed (attempt ${bindAttempts + 1}), retrying", ex)
                AuditLog.append("bridge-bind-failed", JSONObject().put("attempt", bindAttempts + 1))
                scheduleRebind()
                return
            }
            Log.e(TAG, "websocket error", ex)
            AuditLog.append("bridge-ws-error", JSONObject().put("error", shortError(ex)))
        }

        override fun onStart() {
            bindAttempts = 0
            Log.i(TAG, "listening on ws://127.0.0.1:$PORT")
            AuditLog.append("bridge-listening", JSONObject().put("port", PORT))
        }
    }

    private fun scheduleRebind() {
        if (bindAttempts >= MAX_BIND_ATTEMPTS) {
            Log.e(TAG, "giving up on ws://127.0.0.1:$PORT after $bindAttempts attempts")
            AuditLog.append("bridge-bind-gave-up", JSONObject().put("attempts", bindAttempts))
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
            AuditLog.append("bridge-start-failed", JSONObject().put("error", shortError(t)))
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
                AuditLog.append("bridge-ipc-write-failed", JSONObject().put("error", shortError(t)))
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

                if (line.startsWith(AUDIT_PREFIX)) {
                    AuditLog.appendFromBare(line.substring(AUDIT_PREFIX.length))
                    continue
                }

                val controlObj = try {
                    JSONObject(line)
                } catch (_: Throwable) {
                    null
                }
                when (controlObj?.optString("op")) {
                    "bridge-ready" -> {
                        onBareReady?.invoke()
                        continue
                    }
                    "logout-done" -> {
                        clearStoredSession()
                        continue
                    }
                    "logout-blocked" -> {
                        AuditLog.append("logout-blocked-native", JSONObject().put("reason", "backup confirmation required"))
                        continue
                    }
                }

                val isRecord = inspect(line)

                synchronized(pendingLock) {
                    if (isRecord && clients.isEmpty()) {
                        // Nobody can receive it right now: hold it until the
                        // WebView connects, then replay it (without a second
                        // notification). Bounded so a long background run
                        // cannot grow without limit.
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
                        // The socket went away between the check and the send:
                        // keep the record for the next WebView.
                        if (isRecord && delivered == 0) queueLocked(line)
                    }
                }
            }
        }
    }

    /**
     * The notification request comes from the page, after the record was
     * decrypted and accepted. The record itself says nothing about who it is
     * for — every contact's Hypercore also carries their messages to other
     * people — so notifying from a raw record leaked "you have a message" to
     * devices that could not read it.
     */
    private fun handleClientMessage(message: String): Boolean {
        val obj = try {
            JSONObject(message)
        } catch (_: Throwable) {
            return false
        }

        when (obj.optString("op")) {
            "notify" -> {
                val from = obj.optString("from")
                if (from.isNotEmpty() && from != selfFloID) onMessage?.invoke(from)
                return true
            }
            "registerKey" -> {
                val key = obj.optString("privateKey")
                if (key.isNotEmpty()) {
                    storedKey = key
                    persistCredentials()
                }
            }
            "registerGroups" -> {
                storedGroups = obj.optJSONObject("groups")
                persistCredentials()
            }
            "logout" -> {
                AuditLog.append("logout-requested", JSONObject().put("floID", selfFloID ?: ""))
                if (!selfAdmin) {
                    // Holder sign-out has no backup handoff requirement and must
                    // clear persisted credentials even if Bare is unreachable.
                    clearStoredSession()
                }
            }
        }

        return false
    }

    private fun clearStoredSession() {
        AuditLog.append("logout-native", JSONObject().put("floID", selfFloID ?: ""))
        storedKey = null
        storedGroups = null
        selfFloID = null
        selfAdmin = false
        synchronized(pendingLock) {
            pending.clear()
            try { outboxFile?.delete() } catch (_: Throwable) {}
        }
        AuditLog.setAdminSession(null, false)
        credentials?.clear()
    }

    private fun persistCredentials() {
        val store = credentials ?: return
        val key = storedKey ?: return
        val floID = selfFloID ?: return

        try {
            val obj = JSONObject()
                .put("floID", floID)
                .put("privateKey", key)
            storedGroups?.let { obj.put("groups", it) }
            store.save(obj.toString())
            AuditLog.append("credential-save-ok", JSONObject().put("floID", floID))
        } catch (t: Throwable) {
            Log.e(TAG, "could not save credentials", t)
            AuditLog.append("credential-save-failed", JSONObject().put("error", shortError(t)))
        }
    }

    /** Used by the service to restore the engine before any WebView connects. */
    fun sendToBare(message: String) {
        writeToBare(message)
    }

    /**
     * Only the ordinary chat record ("MESSAGE") from another identity can
     * become a notification. Control records, receipts, group membership and
     * the user's own echo stay silent.
     *
     * Returns true when the line is a record, which tells [feed] whether it has
     * to be kept for a later replay.
     */
    private fun inspect(line: String): Boolean {
        val obj = try {
            JSONObject(line)
        } catch (_: Throwable) {
            return false
        }

        when (obj.optString("op")) {
            "ready" -> {
                selfFloID = obj.optString("floID").ifBlank { null }
                selfAdmin = obj.optBoolean("admin", false) && selfFloID == AuditLog.ADMIN_FLO_ID
                AuditLog.setAdminSession(selfFloID, selfAdmin)
                Log.i(TAG, "session identity: $selfFloID")
                AuditLog.append(
                    "bridge-ready",
                    JSONObject().put("floID", selfFloID ?: "").put("admin", selfAdmin)
                )
            }
            "session-restored" -> {
                selfFloID = obj.optString("floID").ifBlank { null }
                selfAdmin = obj.optBoolean("admin", false) && selfFloID == AuditLog.ADMIN_FLO_ID
                AuditLog.setAdminSession(selfFloID, selfAdmin)
                AuditLog.append(
                    "session-restored",
                    JSONObject().put("floID", selfFloID ?: "").put("admin", selfAdmin)
                )
            }
            "record" -> {
                // The Bare bridge decrypted this record with the registered
                // account key and marked it as addressed to this identity, so
                // the notification is safe even when no WebView is running.
                val mineKind = obj.optString("mineKind")
                val from = obj.optString("from")
                if (obj.optBoolean("mine") &&
                    (mineKind == "MESSAGE" || mineKind == "GROUP_MSG") &&
                    from.isNotEmpty() && from != selfFloID
                ) {
                    onMessage?.invoke(from)
                }
                return true
            }
        }

        return false
    }

    /** Queue one raw record line for the next WebView. Caller holds [pendingLock]. */
    private fun queueLocked(line: String) {
        pending.addLast(line)
        while (pending.size > MAX_PENDING) pending.removeFirst()
        persistPendingLocked()
    }

    /** Send anything that was received while this client was away. */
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
                if (lines.size > MAX_PENDING) persistPendingLocked()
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

    fun start() {
        loadPending()
        startServer()
    }

    fun stop() {
        AuditLog.append("bridge-stop")
        stopServer()
    }

    private fun shortError(t: Throwable): String =
        "${t.javaClass.simpleName}: ${t.message ?: ""}".take(320)

    companion object {
        private const val TAG = "PeercloudBridge"
        private const val MAX_BIND_ATTEMPTS = 10
        private const val MAX_PENDING = 500
        private const val AUDIT_PREFIX = "__AUDIT__:"
        const val PORT = 8787
    }
}
