package com.example.websitetopk

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** The access key is never built into the APK or placed in URLs. */
internal object ServerAccess {
    private const val alias = "bolt_server_access_v1"
    private const val pref = "bolt_server_access"
    @Volatile private var token = ""

    val configured: Boolean get() = token.isNotEmpty()
    val authorization: String? get() = token.takeIf { it.isNotEmpty() }?.let { "Bearer $it" }

    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(alias, null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build())
        }.generateKey()
    }

    @Synchronized fun load(context: Context) {
        val prefs = context.getSharedPreferences(pref, Context.MODE_PRIVATE)
        token = runCatching {
            val encrypted = Base64.decode(prefs.getString("cipher", ""), Base64.NO_WRAP)
            val iv = Base64.decode(prefs.getString("iv", ""), Base64.NO_WRAP)
            if (encrypted.isEmpty() || iv.isEmpty()) "" else {
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, iv))
                cipher.doFinal(encrypted).toString(Charsets.UTF_8).takeIf(::valid) ?: ""
            }
        }.getOrDefault("")
    }

    fun valid(value: String): Boolean = Regex("[0-9a-f]{64}").matches(value)

    @Synchronized fun save(context: Context, value: String) {
        require(valid(value)) { "Enter the 64-character Bolt Server access key." }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, key())
        }
        val bytes = cipher.doFinal(value.toByteArray(Charsets.UTF_8))
        check(context.getSharedPreferences(pref, Context.MODE_PRIVATE).edit()
            .putString("cipher", Base64.encodeToString(bytes, Base64.NO_WRAP))
            .putString("iv", Base64.encodeToString(cipher.iv, Base64.NO_WRAP)).commit()) {
            "Could not securely save access key."
        }
        token = value
    }
}
