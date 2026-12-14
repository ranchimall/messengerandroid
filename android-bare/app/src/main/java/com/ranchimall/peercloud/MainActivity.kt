package com.ranchimall.peercloud

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.os.PowerManager
import android.provider.Settings
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.webkit.WebSettings
import android.webkit.WebView

/**
 * Thin WebView shell around the vendored messenger UI.
 *
 * The activity also owns the message-notification deep link: BareService puts
 * the sender's FLO address in the notification intent, and this activity turns
 * it into the app's own route (`#/chat_page/messages?address=<FLO ID>`) so the
 * conversation opens directly on top of that sender.
 */
class MainActivity : Activity() {

    private lateinit var webView: WebView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        showBackgroundOnboarding()

        webView = findViewById(R.id.webview)
        webView.setBackgroundColor(0xFF000000.toInt())
        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            databaseEnabled = true
            allowFileAccess = true
            allowContentAccess = true
            mixedContentMode = WebSettings.MIXED_CONTENT_ALWAYS_ALLOW
            cacheMode = WebSettings.LOAD_DEFAULT
        }

        // Cold start from a notification: load the SPA straight on the chat route.
        // index.html reads window.location.hash after its own init() and then
        // routes, so the conversation opens once the messenger has loaded.
        webView.loadUrl(appUrl(intent?.getStringExtra(EXTRA_CHAT_ADDRESS)))

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }

        startForegroundService(Intent(this, BareService::class.java))
    }

    private fun showBackgroundOnboarding() {
        val prefs = getSharedPreferences("peercloud", MODE_PRIVATE)
        if (prefs.getBoolean("background_onboarding_done_v2", false)) return

        AlertDialog.Builder(this)
            .setTitle("Messages while the app is closed")
            .setMessage(
                "Android and many phone makers stop background apps to save power. Without " +
                    "permission, RanchiMall Messenger only receives messages while it is open.\n\n" +
                    "Please allow:\n" +
                    "1. Background activity / unrestricted battery\n" +
                    "2. Auto-start (if your phone has it)\n\n" +
                    "Menu names differ by phone."
            )
            .setPositiveButton("Set up") { _, _ -> requestBatteryExemption() }
            .setNegativeButton("Later") { _, _ ->
                prefs.edit().putBoolean("background_onboarding_done_v2", true).apply()
            }
            .setCancelable(false)
            .show()
    }

    private fun requestBatteryExemption() {
        val power = getSystemService(PowerManager::class.java)
        if (power != null && !power.isIgnoringBatteryOptimizations(packageName)) {
            try {
                startActivityForResult(
                    Intent(
                        Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                        Uri.parse("package:$packageName")
                    ),
                    REQUEST_BATTERY_OPT
                )
                return
            } catch (_: Throwable) {
            }
        }
        showAutoStartInstructions()
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_BATTERY_OPT) showAutoStartInstructions()
    }

    private fun showAutoStartInstructions() {
        AlertDialog.Builder(this)
            .setTitle("One more step: auto-start")
            .setMessage(
                "Open Settings -> Apps -> RanchiMall Messenger -> Battery (or search Settings " +
                    "for \"auto-start\" / \"background activity\"), and enable:\n\n" +
                    "- Allow background activity / unrestricted battery\n" +
                    "- Allow auto-start (only on phones that show it)\n\n" +
                    "Phone makers protect the auto-start setting, so it can only be changed by " +
                    "you in Settings."
            )
            .setPositiveButton("Open app info") { _, _ -> openAppInfo() }
            .setNegativeButton("Done") { _, _ -> finishBackgroundOnboarding() }
            .setOnDismissListener { finishBackgroundOnboarding() }
            .show()
    }

    private fun finishBackgroundOnboarding() {
        getSharedPreferences("peercloud", MODE_PRIVATE)
            .edit()
            .putBoolean("background_onboarding_done_v2", true)
            .apply()
    }

    private fun openAppInfo() {
        try {
            startActivity(
                Intent(
                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:$packageName")
                )
            )
        } catch (_: Throwable) {
        }
    }

    /**
     * Single-top launch: the notification reuses the running activity, so the
     * WebView (and its P2P session) survives and we just steer its router.
     */
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)

        val address = intent.getStringExtra(EXTRA_CHAT_ADDRESS) ?: return
        openConversation(address)
    }

    private fun appUrl(address: String?): String {
        val base = "$ASSET_URL?p2p=1"
        if (address.isNullOrEmpty()) return base
        return base + chatRoute(address)
    }

    private fun chatRoute(address: String): String =
        "#/chat_page/messages?address=${Uri.encode(address)}"

    /**
     * index.html listens for `hashchange` and routes on it, so assigning the
     * hash is enough to switch conversations without reloading the SPA.
     */
    private fun openConversation(address: String) {
        val hash = chatRoute(address).replace("'", "\\'")
        webView.evaluateJavascript("window.location.hash = '$hash'", null)
    }

    override fun onDestroy() {
        webView.destroy()
        super.onDestroy()
    }

    companion object {
        /** Sender FLO address carried by a message notification. */
        const val EXTRA_CHAT_ADDRESS = "chat_address"

        private const val ASSET_URL = "file:///android_asset/app/index.html"
        private const val REQUEST_BATTERY_OPT = 1001
    }
}
