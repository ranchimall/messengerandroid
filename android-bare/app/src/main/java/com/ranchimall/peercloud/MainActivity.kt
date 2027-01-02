package com.ranchimall.peercloud

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.os.PowerManager
import android.provider.Settings
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.WindowInsets
import android.webkit.JavascriptInterface
import android.webkit.RenderProcessGoneDetail
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.core.content.FileProvider
import org.json.JSONObject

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
        insetContentUnderSystemBars()

        WebView.setWebContentsDebuggingEnabled(
            applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0
        )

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
            cacheMode = WebSettings.LOAD_NO_CACHE
        }
        webView.clearCache(true)
        webView.webViewClient = object : WebViewClient() {
            override fun onPageFinished(view: WebView?, url: String?) {
                AuditLog.append("page-load-finished", JSONObject().put("url", url ?: ""))
            }

            override fun onReceivedError(
                view: WebView?,
                request: WebResourceRequest?,
                error: WebResourceError?
            ) {
                AuditLog.append(
                    "page-load-error",
                    JSONObject()
                        .put("url", request?.url?.toString() ?: "")
                        .put("errorCode", error?.errorCode ?: 0)
                        .put("description", error?.description?.toString() ?: "")
                )
            }

            override fun onRenderProcessGone(view: WebView?, detail: RenderProcessGoneDetail?): Boolean {
                AuditLog.append(
                    "webview-renderer-gone",
                    JSONObject().put("didCrash", detail?.didCrash() ?: false)
                )
                if (!isFinishing && !isDestroyed) {
                    runOnUiThread {
                        try {
                            recreate()
                        } catch (_: Throwable) {
                        }
                    }
                }
                return true
            }
        }
        webView.webChromeClient = WebChromeClient()
        webView.addJavascriptInterface(object {
            @JavascriptInterface
            fun bridgeToken(): String = BridgeAuth.token

            @JavascriptInterface
            fun appVersion(): String {
                return try {
                    val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        packageManager.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0))
                    } else {
                        @Suppress("DEPRECATION")
                        packageManager.getPackageInfo(packageName, 0)
                    }
                    info.versionName ?: ""
                } catch (_: Throwable) {
                    ""
                }
            }

            @JavascriptInterface
            fun auditEvent(event: String, fieldsJson: String) {
                try {
                    val fields = if (fieldsJson.isBlank()) JSONObject() else JSONObject(fieldsJson)
                    AuditLog.append(event.ifBlank { "js-event" }, fields)
                } catch (t: Throwable) {
                    AuditLog.append("log-event-failed", JSONObject().put("error", t.message ?: t.javaClass.simpleName))
                }
            }

            @JavascriptInterface
            fun auditLogInfo(): String {
                if (!AuditLog.isAdminSession()) return deniedJson("not authorized")
                return try {
                    AuditLog.info(this@MainActivity).toString()
                } catch (t: Throwable) {
                    JSONObject().put("ok", false).put("error", shortError(t)).toString()
                }
            }

            @JavascriptInterface
            fun exportAuditLog(): String {
                if (!AuditLog.isAdminSession()) return deniedJson("not authorized")
                return try {
                    val file = AuditLog.writeExportFile(this@MainActivity)
                    AuditLog.append("audit-log-exported", JSONObject().put("file", file.name))
                    runOnUiThread {
                        try {
                            val uri = FileProvider.getUriForFile(
                                this@MainActivity,
                                "$packageName.fileprovider",
                                file
                            )
                            val send = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(Intent.EXTRA_STREAM, uri)
                                clipData = ClipData.newUri(contentResolver, "audit log", uri)
                                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                            }
                            startActivity(Intent.createChooser(send, "Export audit log"))
                        } catch (t: Throwable) {
                            AuditLog.append("audit-export-failed", JSONObject().put("error", shortError(t)))
                        }
                    }
                    JSONObject().put("ok", true).put("file", file.name).toString()
                } catch (t: Throwable) {
                    AuditLog.append("audit-export-failed", JSONObject().put("error", shortError(t)))
                    JSONObject().put("ok", false).put("error", shortError(t)).toString()
                }
            }

            @JavascriptInterface
            fun copyAuditLog(): String {
                if (!AuditLog.isAdminSession()) return deniedJson("not authorized")
                return try {
                    val text = AuditLog.copyText(this@MainActivity)
                    val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    clipboard.setPrimaryClip(ClipData.newPlainText("PeerCloud audit log", text))
                    AuditLog.append("audit-log-copied", JSONObject().put("chars", text.length))
                    JSONObject().put("ok", true).put("chars", text.length).toString()
                } catch (t: Throwable) {
                    JSONObject().put("ok", false).put("error", shortError(t)).toString()
                }
            }

            @JavascriptInterface
            fun clearAuditLog(): String {
                if (!AuditLog.isAdminSession()) return deniedJson("not authorized")
                return try {
                    AuditLog.clear(this@MainActivity)
                    JSONObject().put("ok", true).toString()
                } catch (t: Throwable) {
                    JSONObject().put("ok", false).put("error", shortError(t)).toString()
                }
            }

            @JavascriptInterface
            fun reloadApp() {
                runOnUiThread {
                    webView.clearHistory()
                    webView.loadUrl("$ASSET_URL?p2p=1")
                }
            }
        }, "PeercloudNative")

        // Cold start from a notification.
        webView.loadUrl(appUrl(intent?.getStringExtra(EXTRA_CHAT_ADDRESS), walletQueryFrom(intent)))

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }

        startForegroundService(Intent(this, BareService::class.java))
    }

    /**
     * The activity targets Android 15, where the window is edge-to-edge: the
     * WebView is laid out behind the status bar and the navigation bar.
     *
     * That is only invisible with gesture navigation. With the three-button
     * navigation bar the system buttons are drawn on top of the messenger's own
     * bottom tab bar ("Chat / Mail / Settings") and hide its labels. So the
     * web view is inset by the system bars instead of being drawn under them,
     * and the IME is handled as well so the message field stays above the
     * keyboard on every OS version (not just where legacy adjustResize applies).
     */
    private fun insetContentUnderSystemBars() {
        val root = findViewById<View>(R.id.app_root)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            // Applies to all versions: before Android 15 this simply makes the
            // window edge-to-edge so the insets below are the single source of
            // truth for the content bounds.
            window.setDecorFitsSystemWindows(false)
            root.setOnApplyWindowInsetsListener { view, insets ->
                val bars = insets.getInsets(
                    WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout()
                )
                val ime = insets.getInsets(WindowInsets.Type.ime())
                view.setPadding(
                    bars.left,
                    bars.top,
                    bars.right,
                    maxOf(bars.bottom, ime.bottom),
                )
                insets
            }
        } else {
            @Suppress("DEPRECATION")
            window.decorView.systemUiVisibility = window.decorView.systemUiVisibility or
                View.SYSTEM_UI_FLAG_LAYOUT_STABLE or
                View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN or
                View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
            @Suppress("DEPRECATION")
            root.setOnApplyWindowInsetsListener { view, insets ->
                view.setPadding(
                    insets.systemWindowInsetLeft,
                    insets.systemWindowInsetTop,
                    insets.systemWindowInsetRight,
                    insets.systemWindowInsetBottom,
                )
                insets
            }
        }

        root.requestApplyInsets()
    }

    /**
     * Android and many phone makers stop background apps unless the user
     * explicitly allows it. Auto-start is not an install-time permission (on
     * several phones it is guarded by a protected system setting), so the
     * earliest place to explain and guide the user is the first launch.
     * Without these settings messages only arrive when the app is opened.
     */
    private fun showBackgroundOnboarding() {
        val prefs = getSharedPreferences("peercloud", MODE_PRIVATE)
        if (prefs.getBoolean("background_onboarding_done", false)) return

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
                prefs.edit().putBoolean("background_onboarding_done", true).apply()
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
                // fall through to the explanation screen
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
                    "you in Settings. After that the app can wake up and notify even after a restart."
            )
            .setPositiveButton("Open app info") { _, _ -> openAppInfo() }
            .setNegativeButton("Done") { _, _ -> finishBackgroundOnboarding() }
            .setOnDismissListener { finishBackgroundOnboarding() }
            .show()
    }

    private fun finishBackgroundOnboarding() {
        getSharedPreferences("peercloud", MODE_PRIVATE)
            .edit()
            .putBoolean("background_onboarding_done", true)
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
            // settings unavailable
        }
    }

    /**
     * Single-top launch: the notification reuses the running activity, so the
     * WebView (and its P2P session) survives and we just steer its router.
     */
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)

        val walletQuery = walletQueryFrom(intent)
        if (walletQuery != null) {
            openWalletQuery(walletQuery)
            return
        }

        val address = intent.getStringExtra(EXTRA_CHAT_ADDRESS) ?: return
        openConversation(address)
    }

    private fun walletQueryFrom(intent: Intent?): String? {
        val data = intent?.data ?: return null
        val custom = data.scheme == "ranchimall" && data.host == "wallet"
        val web = data.scheme == "https" && data.host == "ranchimall.github.io" &&
            data.path?.startsWith("/messenger/wallet") == true
        if (!custom && !web) return null
        return data.query
    }

    private fun appUrl(address: String?, walletQuery: String? = null): String {
        var url = "$ASSET_URL?p2p=1"
        if (!address.isNullOrEmpty()) url += chatRoute(address)
        if (!walletQuery.isNullOrEmpty()) url += "&walletQuery=" + Uri.encode(walletQuery)
        return url
    }

    private fun openWalletQuery(query: String) {
        webView.evaluateJavascript(
            "window.walletUI && window.walletUI.openWithLink(" + org.json.JSONObject.quote(query) + ")",
            null
        )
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

    @Suppress("DEPRECATION")
    override fun onBackPressed() {
        if (!::webView.isInitialized) {
            super.onBackPressed()
            return
        }
        webView.evaluateJavascript(
            "(function(){try{return !!(window.walletUI && window.walletUI.handleBack && window.walletUI.handleBack())}catch(e){return false}})()"
        ) { result ->
            if (result == "true") return@evaluateJavascript
            if (webView.canGoBack()) webView.goBack() else finish()
        }
    }

    override fun onResume() {
        super.onResume()
        AuditLog.append("app-foreground", JSONObject().put("activity", "MainActivity"))
    }

    override fun onPause() {
        AuditLog.append("app-background", JSONObject().put("activity", "MainActivity"))
        super.onPause()
    }

    override fun onDestroy() {
        AuditLog.append("activity-destroy", JSONObject().put("activity", "MainActivity"))
        if (::webView.isInitialized) {
            webView.destroy()
        }
        super.onDestroy()
    }

    private fun deniedJson(error: String): String =
        JSONObject().put("ok", false).put("error", error).toString()

    private fun shortError(t: Throwable): String =
        "${t.javaClass.simpleName}: ${t.message ?: ""}".take(320)

    companion object {
        private const val REQUEST_BATTERY_OPT = 1001

        /** Sender FLO address carried by a message notification. */
        const val EXTRA_CHAT_ADDRESS = "chat_address"

        private const val ASSET_URL = "file:///android_asset/app/index.html"
    }
}
