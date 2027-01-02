package com.ranchimall.peercloud

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

object AuditLog {
    const val ADMIN_FLO_ID = "F9MFridwyg7ZgXAsWDrxEXiepGUhTLJ3oQ"

    private const val ACTIVE_FILE = "audit-log.jsonl"
    private const val ROTATED_1 = "audit-log.1.jsonl"
    private const val ROTATED_2 = "audit-log.2.jsonl"
    private const val MAX_BYTES = 2L * 1024L * 1024L
    private const val MAX_STRING = 320
    private const val MAX_STACK = 1400
    private val REDACTED_KEYS = setOf(
        "privatekey", "private_key", "privkey", "priv_key",
        "writersecret", "writer_secret", "secret", "token",
        "invite", "invitecode", "code", "payload", "body",
        "password", "pin", "seed", "mnemonic", "wif"
    )
    private val RESERVED_KEYS = setOf("seq", "ts", "event")

    private val lock = Any()
    private val writer = Executors.newSingleThreadExecutor { r ->
        Thread(r, "peercloud-audit").apply { isDaemon = true }
    }

    @Volatile private var appContext: Context? = null
    @Volatile private var seq: Long = 0
    @Volatile private var sessionFloID: String? = null
    @Volatile private var sessionAdmin: Boolean = false

    fun init(context: Context) {
        synchronized(lock) {
            if (appContext != null) return
            appContext = context.applicationContext
            seq = loadLastSeq(context)
        }
        val prefs = context.getSharedPreferences("peercloud_audit", Context.MODE_PRIVATE)
        if (prefs.getBoolean("previous_crash", false)) {
            val previous = prefs.getString("previous_crash_summary", "") ?: ""
            prefs.edit().putBoolean("previous_crash", false).remove("previous_crash_summary").apply()
            append("previous-crash-detected", JSONObject().put("summary", previous.take(MAX_STRING)))
        }
    }

    fun setAdminSession(floID: String?, admin: Boolean) {
        sessionFloID = floID
        sessionAdmin = admin && floID == ADMIN_FLO_ID
    }

    fun isAdminSession(): Boolean =
        sessionAdmin && sessionFloID == ADMIN_FLO_ID

    fun logAppStart(context: Context) {
        val (versionName, versionCode) = versionInfo(context)
        append(
            "app-start",
            JSONObject()
                .put("version", versionName)
                .put("versionCode", versionCode)
                .put("android", Build.VERSION.RELEASE ?: "")
                .put("sdk", Build.VERSION.SDK_INT)
                .put("device", "${Build.MANUFACTURER} ${Build.MODEL}".trim())
        )
        append("run-start", JSONObject().put("pid", android.os.Process.myPid()))
    }

    fun append(event: String, fields: JSONObject? = null, sync: Boolean = false) {
        if (appContext == null) return
        if (sync) {
            synchronized(lock) { writeLocked(event, fields, true) }
        } else {
            writer.execute {
                try {
                    synchronized(lock) { writeLocked(event, fields, false) }
                } catch (_: Throwable) {
                }
            }
        }
    }

    fun appendFromBare(json: String) {
        try {
            val obj = JSONObject(json)
            val event = obj.optString("event").ifBlank { "bare-event" }
            obj.remove("event")
            append(event, obj)
        } catch (t: Throwable) {
            append("log-parse-failed", JSONObject().put("error", shortError(t)))
        }
    }

    fun recordCrash(thread: Thread, throwable: Throwable) {
        val context = appContext ?: return
        val stack = throwable.stackTraceToString().take(MAX_STACK)
        val fields = JSONObject()
            .put("thread", thread.name)
            .put("type", throwable.javaClass.name)
            .put("message", throwable.message ?: "")
            .put("stack", stack)
        synchronized(lock) {
            writeLocked("crash", fields, true)
        }
        try {
            context.getSharedPreferences("peercloud_audit", Context.MODE_PRIVATE)
                .edit()
                .putBoolean("previous_crash", true)
                .putString("previous_crash_summary", "${throwable.javaClass.name}: ${throwable.message ?: ""}".take(MAX_STRING))
                .commit()
        } catch (_: Throwable) {
        }
    }

    fun info(context: Context): JSONObject {
        drain()
        synchronized(lock) {
            val files = listOf(ROTATED_2, ROTATED_1, ACTIVE_FILE).map { File(context.filesDir, it) }
            var bytes = 0L
            var lines = 0
            for (file in files) {
                if (!file.exists()) continue
                bytes += file.length()
                try {
                    file.useLines { count -> lines += count.count { it.isNotBlank() } }
                } catch (_: Throwable) {
                }
            }
            return JSONObject()
                .put("ok", true)
                .put("bytes", bytes)
                .put("lines", lines)
                .put("files", files.count { it.exists() })
        }
    }

    fun exportText(context: Context): String {
        drain()
        synchronized(lock) {
            val sb = StringBuilder()
            val (versionName, versionCode) = versionInfo(context)
            val range = logTimeRange(context)
            sb.append("PeerCloud application audit log\n")
            sb.append("Exported: ").append(formatTime(System.currentTimeMillis())).append('\n')
            sb.append("Version: ").append(versionName).append(" (").append(versionCode).append(")\n")
            sb.append("FLO ID: ").append(sessionFloID ?: "unknown").append('\n')
            sb.append("Role: ").append(if (isAdminSession()) "admin" else "holder").append('\n')
            sb.append("Device: ").append(Build.MANUFACTURER).append(' ').append(Build.MODEL).append('\n')
            sb.append("Android: ").append(Build.VERSION.RELEASE).append(" (SDK ").append(Build.VERSION.SDK_INT).append(")\n")
            if (range.first != null || range.second != null) {
                sb.append("Log range: ")
                    .append(range.first?.let { formatTime(it) } ?: "unknown")
                    .append(" to ")
                    .append(range.second?.let { formatTime(it) } ?: "unknown")
                    .append('\n')
            }
            sb.append("\n")
            for (name in listOf(ROTATED_2, ROTATED_1, ACTIVE_FILE)) {
                val file = File(context.filesDir, name)
                if (!file.exists() || file.length() == 0L) continue
                sb.append("--- ").append(name).append(" ---\n")
                try {
                    sb.append(file.readText())
                    if (!sb.endsWith("\n")) sb.append('\n')
                } catch (t: Throwable) {
                    sb.append("could not read log: ").append(shortError(t)).append('\n')
                }
            }
            return sb.toString()
        }
    }

    fun writeExportFile(context: Context): File {
        val dir = File(context.filesDir, "exports").apply { mkdirs() }
        val stamp = SimpleDateFormat("yyyyMMdd-HHmmss-SSS", Locale.US).format(Date())
        val file = File(dir, "peercloud-audit-$stamp.txt")
        file.writeText(exportText(context))
        return file
    }

    fun copyText(context: Context): String = exportText(context)

    fun clear(context: Context) {
        drain()
        synchronized(lock) {
            for (name in listOf(ACTIVE_FILE, ROTATED_1, ROTATED_2)) {
                val file = File(context.filesDir, name)
                if (file.exists()) file.delete()
            }
            val exports = File(context.filesDir, "exports")
            exports.listFiles()?.forEach { file ->
                if (file.name.startsWith("peercloud-audit-")) file.delete()
            }
            writeLocked("log-cleared", JSONObject(), true)
        }
    }

    private fun drain() {
        try {
            val latch = CountDownLatch(1)
            writer.execute { latch.countDown() }
            latch.await(2, TimeUnit.SECONDS)
        } catch (_: Throwable) {
        }
    }

    private fun formatTime(ts: Long): String =
        SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US).format(Date(ts))

    private fun logTimeRange(context: Context): Pair<Long?, Long?> {
        var first: Long? = null
        var last: Long? = null
        for (name in listOf(ROTATED_2, ROTATED_1, ACTIVE_FILE)) {
            val file = File(context.filesDir, name)
            if (!file.exists()) continue
            try {
                file.useLines { lines ->
                    for (line in lines) {
                        if (line.isBlank()) continue
                        try {
                            val ts = JSONObject(line).optLong("ts", 0L)
                            if (ts > 0L) {
                                if (first == null) first = ts
                                last = ts
                            }
                        } catch (_: Throwable) {
                        }
                    }
                }
            } catch (_: Throwable) {
            }
        }
        return first to last
    }

    private fun writeLocked(event: String, fields: JSONObject?, sync: Boolean) {
        val context = appContext ?: return
        val active = File(context.filesDir, ACTIVE_FILE)
        try {
            if (active.exists() && active.length() >= MAX_BYTES) rotate()
            seq += 1
            val entry = JSONObject()
            entry.put("seq", seq)
            entry.put("ts", System.currentTimeMillis())
            entry.put("event", cleanString(event, 80))
            if (fields != null) {
                val keys = fields.keys()
                while (keys.hasNext()) {
                    val key = keys.next()
                    if (RESERVED_KEYS.contains(key.lowercase(Locale.US))) continue
                    val value = sanitizeValue(key, fields.opt(key))
                    if (value != null && value != JSONObject.NULL) entry.put(key, value)
                }
            }
            val line = entry.toString() + "\n"
            FileOutputStream(active, true).use { out ->
                out.write(line.toByteArray(Charsets.UTF_8))
                out.flush()
                if (sync) {
                    try {
                        out.fd.sync()
                    } catch (_: Throwable) {
                    }
                }
            }
        } catch (t: Throwable) {
            try {
                File(context.filesDir, "audit-log-error.txt")
                    .appendText("${System.currentTimeMillis()} ${shortError(t)}\n")
            } catch (_: Throwable) {
            }
        }
    }

    private fun rotate() {
        val context = appContext ?: return
        val dir = context.filesDir
        val active = File(dir, ACTIVE_FILE)
        val r1 = File(dir, ROTATED_1)
        val r2 = File(dir, ROTATED_2)
        if (r2.exists()) r2.delete()
        if (r1.exists()) r1.renameTo(r2)
        if (active.exists()) active.renameTo(r1)
    }

    private fun loadLastSeq(context: Context): Long {
        var maxSeq = 0L
        for (name in listOf(ACTIVE_FILE, ROTATED_1, ROTATED_2)) {
            val file = File(context.filesDir, name)
            if (!file.exists()) continue
            try {
                file.useLines { lines ->
                    val list = lines.filter { it.isNotBlank() }.toList()
                    for (line in list.asReversed()) {
                        try {
                            val parsed = JSONObject(line).optLong("seq", 0L)
                            if (parsed > maxSeq) maxSeq = parsed
                            if (parsed > 0L) break
                        } catch (_: Throwable) {
                        }
                    }
                }
            } catch (_: Throwable) {
            }
        }
        return maxSeq
    }

    private fun sanitizeValue(key: String, value: Any?): Any? {
        if (value == null || value == JSONObject.NULL) return null
        val lower = key.lowercase(Locale.US)
        if (REDACTED_KEYS.contains(lower)) return "[redacted]"
        return when (value) {
            is JSONObject -> {
                val out = JSONObject()
                val keys = value.keys()
                while (keys.hasNext()) {
                    val childKey = keys.next()
                    if (RESERVED_KEYS.contains(childKey.lowercase(Locale.US))) continue
                    val cleaned = sanitizeValue(childKey, value.opt(childKey))
                    if (cleaned != null && cleaned != JSONObject.NULL) out.put(childKey, cleaned)
                }
                out
            }
            is JSONArray -> {
                val out = JSONArray()
                val limit = minOf(value.length(), 30)
                for (i in 0 until limit) {
                    val cleaned = sanitizeValue(key, value.opt(i))
                    out.put(cleaned ?: JSONObject.NULL)
                }
                out
            }
            is String -> cleanString(value, if (lower == "stack") MAX_STACK else MAX_STRING)
            is Number, is Boolean -> value
            else -> cleanString(value.toString(), MAX_STRING)
        }
    }

    private fun cleanString(value: String, max: Int): String {
        val singleLine = value.replace(Regex("[\\r\\n\\t]+"), " ").trim()
        return if (singleLine.length <= max) singleLine else singleLine.take(max) + "…"
    }

    private fun versionInfo(context: Context): Pair<String, Long> {
        return try {
            val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.packageManager.getPackageInfo(context.packageName, PackageManager.PackageInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getPackageInfo(context.packageName, 0)
            }
            val name = info.versionName ?: ""
            val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) info.longVersionCode else {
                @Suppress("DEPRECATION")
                info.versionCode.toLong()
            }
            name to code
        } catch (_: Throwable) {
            "" to 0L
        }
    }

    private fun shortError(t: Throwable): String =
        "${t.javaClass.simpleName}: ${t.message ?: ""}".take(MAX_STRING)
}
