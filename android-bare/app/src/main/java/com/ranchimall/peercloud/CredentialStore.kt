package com.ranchimall.peercloud

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Stores the account key and group keys needed to bring the P2P engine back
 * after the process is killed or the phone reboots.
 *
 * The payload is AES/GCM encrypted with a key that never leaves the Android
 * Keystore, so a backup of the app's files does not expose the FLO private key.
 */
class CredentialStore(context: Context) {

    private val prefs = context.getSharedPreferences("peercloud_secure", Context.MODE_PRIVATE)
    private val keyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    fun save(payload: String) {
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey())
            val encrypted = cipher.doFinal(payload.toByteArray(Charsets.UTF_8))
            val iv = cipher.iv
            val blob = Base64.encodeToString(iv, Base64.NO_WRAP) + ":" +
                Base64.encodeToString(encrypted, Base64.NO_WRAP)
            prefs.edit().putString(KEY_DATA, blob).apply()
            AuditLog.append("credential-store-save-ok")
        } catch (t: Throwable) {
            Log.e(TAG, "could not persist credentials", t)
            AuditLog.append("credential-store-save-failed", org.json.JSONObject().put("error", "${t.javaClass.simpleName}: ${t.message ?: ""}".take(320)))
        }
    }

    fun load(): String? {
        val blob = prefs.getString(KEY_DATA, null) ?: return null
        return try {
            val parts = blob.split(":", limit = 2)
            if (parts.size != 2) return null
            val iv = Base64.decode(parts[0], Base64.NO_WRAP)
            val data = Base64.decode(parts[1], Base64.NO_WRAP)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, secretKey(), GCMParameterSpec(128, iv))
            val raw = String(cipher.doFinal(data), Charsets.UTF_8)
            AuditLog.append("credential-read-ok")
            raw
        } catch (t: Throwable) {
            Log.e(TAG, "could not read credentials", t)
            AuditLog.append("credential-read-failed", org.json.JSONObject().put("error", "${t.javaClass.simpleName}: ${t.message ?: ""}".take(320)))
            null
        }
    }

    fun clear() {
        prefs.edit().remove(KEY_DATA).apply()
    }

    private fun secretKey(): SecretKey {
        (keyStore.getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(
                ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return generator.generateKey()
    }

    companion object {
        private const val TAG = "PeercloudCreds"
        private const val KEYSTORE = "AndroidKeyStore"
        private const val ALIAS = "peercloud-session"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val KEY_DATA = "session"
    }
}
