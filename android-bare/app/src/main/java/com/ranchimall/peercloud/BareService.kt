package com.ranchimall.peercloud

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.Manifest
import android.app.Service
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch
import org.json.JSONObject
import to.holepunch.bare.kit.Ipc
import to.holepunch.bare.kit.Worklet
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * Hosts the Bare worklet. The worklet runs the P2P engine; the UI talks to the
 * host side over the local bridge that will replace the WebSocket server.
 *
 * This first milestone only proves Bare Kit starts the bundle on the device.
 */
class BareService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var worklet: Worklet? = null
    private var ipc: Ipc? = null
    private var bridge: LocalBridge? = null
    private val messageCounts = ConcurrentHashMap<String, AtomicInteger>()
    private lateinit var credentials: CredentialStore

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
        credentials = CredentialStore(this)
        AuditLog.append("bare-service-start")
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startAsForeground(getString(R.string.notification_running))

        if (worklet == null) {
            AuditLog.append("bare-worklet-starting")
            scope.launch {
                var attempt = 0

                while (attempt < MAX_ENGINE_ATTEMPTS) {
                    attempt++
                    try {
                        val w = Worklet(this@BareService)
                        val channel = Ipc(w)
                        worklet = w
                        ipc = channel

                        var localRef: LocalBridge? = null
                        val local = LocalBridge(
                            channel,
                            scope,
                            File(filesDir, PENDING_RECORDS_FILE),
                            credentials,
                            onBareReady = { localRef?.let { restoreSession(it) } }
                        ) { from -> notifyMessage(from) }
                        localRef = local
                        bridge = local
                        local.start()

                        w.start(BUNDLE, null, listOf(filesDir.absolutePath))

                        channel.data.collect { data -> local.feed(data) }
                        return@launch
                    } catch (t: Throwable) {
                        // A failed worklet used to leave the app with no bridge at
                        // all until the next cold start. Retry instead, and release
                        // the previous attempt before trying again.
                        Log.e(TAG, "Bare worklet failed (attempt $attempt)", t)
                        AuditLog.append(
                            "bare-worklet-failed",
                            JSONObject()
                                .put("attempt", attempt)
                                .put("error", "${t.javaClass.simpleName}: ${t.message ?: ""}".take(320))
                        )
                        bridge?.stop()
                        bridge = null
                        ipc = null
                        try {
                            worklet?.close()
                        } catch (_: Throwable) {
                            // best effort
                        }
                        worklet = null

                        delay(1500L * attempt)
                    }
                }

                Log.e(TAG, "giving up on the Bare engine after $attempt attempts")
                AuditLog.append("bare-engine-gave-up", JSONObject().put("attempts", attempt))
            }
        }

        return START_STICKY
    }

    /**
     * The Bare side signals that it is ready for IPC. If a previous session
     * was persisted, hand it back so the engine can come online (and decrypt
     * notifications) even though no WebView exists.
     */
    private fun restoreSession(bridge: LocalBridge) {
        val raw = credentials.load()
        if (raw == null) {
            AuditLog.append("session-restore-skipped", JSONObject().put("reason", "no credentials"))
            return
        }
        AuditLog.append("session-restore-start")

        try {
            val saved = JSONObject(raw)
            val floID = saved.optString("floID")
            val privateKey = saved.optString("privateKey")
            if (floID.isBlank() || privateKey.isBlank()) {
                AuditLog.append("session-restore-failed", JSONObject().put("reason", "incomplete credentials"))
                return
            }

            val restore = JSONObject()
                .put("op", "restoreSession")
                .put("floID", floID)
                .put("privateKey", privateKey)
            saved.optJSONObject("groups")?.let { restore.put("groups", it) }

            bridge.sendToBare(restore.toString())
            AuditLog.append("session-restore-ok", JSONObject().put("floID", floID))
            Log.i(TAG, "restoring background session for $floID")
        } catch (t: Throwable) {
            Log.e(TAG, "could not restore session", t)
            AuditLog.append(
                "session-restore-failed",
                JSONObject().put("error", "${t.javaClass.simpleName}: ${t.message ?: ""}".take(320))
            )
        }
    }

    private fun startAsForeground(text: String) {
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val notification: Notification = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_stat_ranchimall)
            .setContentIntent(open)
            .setOngoing(true)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            // specialUse is not subject to the Android 15 six-hour dataSync
            // timeout, so a long-lived foreground service can keep the P2P
            // engine online between messages.
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun notifyMessage(from: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }

        // Tapping must open the conversation with the sender. A distinct request
        // code per address keeps each notification's intent separate; FLAG_UPDATE_CURRENT
        // then refreshes that same slot when the sender writes again.
        val open = PendingIntent.getActivity(
            this,
            from.hashCode(),
            Intent(this, MainActivity::class.java)
                .putExtra(MainActivity.EXTRA_CHAT_ADDRESS, from),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        // A stable id per sender (the same value is the PendingIntent request
        // code) means a flood of messages becomes one updating notification per
        // conversation instead of one notification per message.
        val count = messageCounts.computeIfAbsent(from) { AtomicInteger() }.incrementAndGet()

        val notification = Notification.Builder(this, MESSAGES_CHANNEL_ID)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(getString(R.string.notification_new_message, from.take(10) + "…"))
            .setNumber(count)
            .setSmallIcon(R.drawable.ic_stat_ranchimall)
            .setContentIntent(open)
            .setAutoCancel(true)
            .setCategory(Notification.CATEGORY_MESSAGE)
            .setPriority(Notification.PRIORITY_HIGH)
            .setDefaults(Notification.DEFAULT_ALL)
            .setWhen(System.currentTimeMillis())
            .build()

        getSystemService(NotificationManager::class.java).notify(from.hashCode(), notification)
    }

    private fun createNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notification_channel),
                NotificationManager.IMPORTANCE_LOW
            )
        )
        manager.createNotificationChannel(
            NotificationChannel(
                MESSAGES_CHANNEL_ID,
                getString(R.string.notification_message_channel),
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = getString(R.string.notification_message_channel_description)
                enableVibration(true)
                setShowBadge(true)
            }
        )
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        AuditLog.append("bare-service-destroy")
        bridge?.stop()
        scope.cancel()
        try {
            worklet?.close()
        } catch (_: Throwable) {
            // best effort
        }
        super.onDestroy()
    }

    companion object {
        private const val TAG = "PeercloudBare"
        private const val CHANNEL_ID = "peercloud-bare"
        private const val MESSAGES_CHANNEL_ID = "messages"
        private const val NOTIFICATION_ID = 1
        private const val PENDING_RECORDS_FILE = "pending-records.jsonl"
        private const val BUNDLE = "app.bundle"
        private const val MAX_ENGINE_ATTEMPTS = 3
    }
}
