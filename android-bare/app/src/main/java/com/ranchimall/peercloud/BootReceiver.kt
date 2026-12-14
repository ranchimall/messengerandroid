package com.ranchimall.peercloud

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log

/**
 * Brings the P2P engine back after a reboot. The service restores the persisted
 * session (encrypted with the Android Keystore) and can notify again without
 * the WebView. OEM auto-start settings still decide whether this really runs.
 */
class BootReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return

        try {
            context.startForegroundService(Intent(context, BareService::class.java))
        } catch (t: Throwable) {
            Log.w("PeercloudBoot", "could not start the engine on boot", t)
        }
    }
}
