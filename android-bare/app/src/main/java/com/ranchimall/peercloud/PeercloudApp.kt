package com.ranchimall.peercloud

import android.app.Application
import org.json.JSONObject

class PeercloudApp : Application() {
    override fun onCreate() {
        super.onCreate()
        AuditLog.init(this)
        AuditLog.logAppStart(this)
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            try {
                AuditLog.recordCrash(thread, throwable)
            } catch (_: Throwable) {
            }
            if (previous != null) {
                previous.uncaughtException(thread, throwable)
            } else {
                android.os.Process.killProcess(android.os.Process.myPid())
                @Suppress("DEPRECATION")
                System.exit(10)
            }
        }
    }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        try {
            AuditLog.append("memory-trim", JSONObject().put("level", level))
        } catch (_: Throwable) {
        }
    }

    override fun onLowMemory() {
        super.onLowMemory()
        try {
            AuditLog.append("memory-low")
        } catch (_: Throwable) {
        }
    }
}
