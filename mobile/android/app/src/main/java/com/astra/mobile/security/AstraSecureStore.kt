package com.astra.mobile.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Android Keystore backed store for namespaced Astra keys.
 * Values are encrypted with a non-exportable AES-256 GCM key; logical key names
 * are expected to be `astra:{tenant}:{identity}:{name}`. Never logs values.
 */
class AstraSecureStore(context: Context) {
    private val prefs = context.getSharedPreferences("astra_secure_store", Context.MODE_PRIVATE)

    private fun masterKey(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = keyStore.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return generator.generateKey()
    }

    fun put(key: String, value: String) {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, masterKey())
        val encrypted = cipher.doFinal(value.toByteArray(Charsets.UTF_8))
        val encoded = Base64.encodeToString(cipher.iv, Base64.NO_WRAP) + ":" +
            Base64.encodeToString(encrypted, Base64.NO_WRAP)
        prefs.edit().putString(PREFIX + key, encoded).apply()
    }

    fun get(key: String): String? {
        val stored = prefs.getString(PREFIX + key, null) ?: return null
        val parts = stored.split(":")
        if (parts.size != 2) throw IllegalStateException("secure_storage_corrupt")
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            val iv = Base64.decode(parts[0], Base64.NO_WRAP)
            val encrypted = Base64.decode(parts[1], Base64.NO_WRAP)
            cipher.init(Cipher.DECRYPT_MODE, masterKey(), GCMParameterSpec(TAG_BITS, iv))
            String(cipher.doFinal(encrypted), Charsets.UTF_8)
        } catch (error: Exception) {
            throw IllegalStateException("secure_storage_corrupt", error)
        }
    }

    fun delete(key: String) {
        prefs.edit().remove(PREFIX + key).apply()
    }

    fun clearScope(prefix: String) {
        val target = PREFIX + prefix
        val editor = prefs.edit()
        for (name in prefs.all.keys) {
            if (name.startsWith(target)) editor.remove(name)
        }
        editor.apply()
        val remaining = prefs.all.keys.filter { it.startsWith(target) }
        if (remaining.isNotEmpty()) throw IllegalStateException("secure_storage_clear_incomplete")
    }

    companion object {
        private const val KEY_ALIAS = "astra_mobile_master_key"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val TAG_BITS = 128
        private const val PREFIX = "v:"
    }
}
