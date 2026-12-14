package com.ranchimall.peercloud

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.content.res.AssetManager
import android.os.Build
import android.os.IBinder
import android.util.Log
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Keeps the Node runtime (Hyperswarm + bridge + local app server) alive while
 * the UI is in the background.
 *
 * The Node project is copied from assets to filesDir on first launch / APK
 * update. mesh-data is deliberately outside the project so updates do not erase
 * the corestore.
 */
class P2PService : Service() {

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startAsForeground(getString(R.string.notification_preparing))

        if (nodeStarted.compareAndSet(false, true)) {
            Thread({ startNode() }, "peercloud-node").start()
        }

        return START_STICKY
    }

    private fun startNode() {
        try {
            val projectDir = File(filesDir, "nodejs-project")

            if (needsCopy(projectDir)) {
                updateNotification(getString(R.string.notification_preparing))
                if (projectDir.exists()) projectDir.deleteRecursively()
                projectDir.mkdirs()
                copyAssetFolder(assets, "nodejs-project", projectDir)
                saveLastUpdate()
            }

            val main = File(projectDir, "main.js")
            if (!main.exists()) {
                Log.e(TAG, "main.js missing at ${main.absolutePath}")
                updateNotification(getString(R.string.node_failed))
                return
            }

            updateNotification(getString(R.string.notification_starting))
            Log.i(TAG, "starting node: ${main.absolutePath}")

            if (!NodeBridge.promoteLibNode()) {
                Log.e(TAG, "could not promote libnode.so to global scope")
            }

            val code = NodeBridge.startNodeWithArguments(
                arrayOf("node", main.absolutePath, filesDir.absolutePath)
            )

            Log.i(TAG, "node exited with $code")
            updateNotification(getString(R.string.notification_stopped))
        } catch (t: Throwable) {
            Log.e(TAG, "node failed", t)
            updateNotification(getString(R.string.node_failed))
        }
    }

    private fun needsCopy(projectDir: File): Boolean {
        if (!File(projectDir, "main.js").exists()) return true
        return lastUpdateTime() != prefs().getLong(KEY_LAST_UPDATE, 0L)
    }

    @Suppress("DEPRECATION")
    private fun lastUpdateTime(): Long = try {
        packageManager.getPackageInfo(packageName, 0).lastUpdateTime
    } catch (e: Exception) {
        0L
    }

    private fun saveLastUpdate() {
        prefs().edit().putLong(KEY_LAST_UPDATE, lastUpdateTime()).apply()
    }

    private fun prefs() = getSharedPreferences("peercloud_android", Context.MODE_PRIVATE)

    private fun copyAssetFolder(assetManager: AssetManager, fromAssetPath: String, toPath: File) {
        val children = assetManager.list(fromAssetPath) ?: emptyArray()

        if (children.isEmpty()) {
            copyAsset(assetManager, fromAssetPath, toPath)
            return
        }

        toPath.mkdirs()
        for (child in children) {
            copyAssetFolder(assetManager, "$fromAssetPath/$child", File(toPath, child))
        }
    }

    private fun copyAsset(assetManager: AssetManager, fromAssetPath: String, toFile: File) {
        toFile.parentFile?.mkdirs()
        assetManager.open(fromAssetPath).use { input ->
            FileOutputStream(toFile).use { output ->
                input.copyTo(output)
            }
        }
    }

    private fun startAsForeground(text: String) {
        val notification = buildNotification(text)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateNotification(text: String) {
        val manager = getSystemService(NotificationManager::class.java)
        manager.notify(NOTIFICATION_ID, buildNotification(text))
    }

    private fun buildNotification(text: String): Notification {
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_sys_upload)
            .setContentIntent(open)
            .setOngoing(true)
            .build()
    }

    private fun createNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notification_channel),
            NotificationManager.IMPORTANCE_LOW
        )
        manager.createNotificationChannel(channel)
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        private const val TAG = "Peercloud"
        private const val CHANNEL_ID = "peercloud-p2p"
        private const val NOTIFICATION_ID = 1
        private const val KEY_LAST_UPDATE = "lastUpdateTime"

        private val nodeStarted = AtomicBoolean(false)
    }
}
