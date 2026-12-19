// SPDX-License-Identifier: GPL-3.0-or-later
package org.safeky.android.crypto

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.suspendCancellableCoroutine

/**
 * Optional biometric convenience unlock.
 *
 * The master passphrase is encrypted with an AES-256-GCM key inside the
 * Android Keystore that requires per-use biometric authentication. The
 * passphrase fallback always remains available. Disabling or changing the
 * passphrase deletes the stored ciphertext and Keystore key.
 */
object BiometricUnlock {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "safeky_biometric_v1"
    private const val PREFS = "safeky_biometric"
    private const val KEY_CIPHERTEXT = "ciphertext"
    private const val KEY_IV = "iv"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"

    fun isAvailable(context: Context): Boolean {
        val manager = BiometricManager.from(context)
        return manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }

    fun hasStoredSecret(context: Context): Boolean {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val ciphertext = prefs.getString(KEY_CIPHERTEXT, null)
        val iv = prefs.getString(KEY_IV, null)
        if (ciphertext.isNullOrEmpty() || iv.isNullOrEmpty()) return false
        return runCatching {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            keyStore.containsAlias(KEY_ALIAS)
        }.getOrDefault(false)
    }

    /** Encrypt the passphrase under a fresh Keystore key after biometric auth. */
    suspend fun enable(activity: FragmentActivity, passphrase: String) {
        if (!isAvailable(activity)) {
            throw IllegalStateException("Keine starke Biometrie auf diesem Gerät verfügbar")
        }
        val key = getOrCreateKey()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val authenticated = promptCipher(activity, cipher)
        val plaintext = passphrase.toByteArray(Charsets.UTF_8)
        try {
            val ciphertext = authenticated.doFinal(plaintext)
            val iv = authenticated.iv
            activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putString(KEY_CIPHERTEXT, Base64.encodeToString(ciphertext, Base64.NO_WRAP))
                .putString(KEY_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
                .apply()
        } finally {
            plaintext.fill(0)
        }
    }

    /** Decrypt the stored passphrase after a successful biometric prompt. */
    suspend fun decryptPassphrase(activity: FragmentActivity): String {
        val prefs = activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val ciphertext = prefs.getString(KEY_CIPHERTEXT, null)
            ?: throw IllegalStateException("Biometrie ist nicht eingerichtet")
        val iv = prefs.getString(KEY_IV, null)
            ?: throw IllegalStateException("Biometrie ist nicht eingerichtet")
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val key = keyStore.getKey(KEY_ALIAS, null) as? SecretKey
            ?: throw IllegalStateException("Biometrie-Schlüssel fehlt; bitte Passphrase verwenden")
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(
            Cipher.DECRYPT_MODE,
            key,
            GCMParameterSpec(128, Base64.decode(iv, Base64.NO_WRAP)),
        )
        val authenticated = promptCipher(activity, cipher)
        val plaintext = authenticated.doFinal(Base64.decode(ciphertext, Base64.NO_WRAP))
        return try {
            String(plaintext, Charsets.UTF_8)
        } finally {
            plaintext.fill(0)
        }
    }

    /** Delete stored ciphertext and Keystore key. */
    fun clear(context: Context) {
        val appContext = context.applicationContext
        appContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().apply()
        runCatching {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (keyStore.containsAlias(KEY_ALIAS)) {
                keyStore.deleteEntry(KEY_ALIAS)
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun getOrCreateKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (keyStore.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            ANDROID_KEYSTORE,
        )
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }
        generator.init(builder.build())
        return generator.generateKey()
    }

    private suspend fun promptCipher(activity: FragmentActivity, cipher: Cipher): Cipher {
        if (activity.isFinishing || activity.isDestroyed) {
            throw IllegalStateException("Aktivität ist nicht mehr verfügbar")
        }
        return suspendCancellableCoroutine { continuation ->
            val executor = ContextCompat.getMainExecutor(activity)
            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (!continuation.isActive) return
                    val unlocked = result.cryptoObject?.cipher
                    if (unlocked != null) {
                        continuation.resume(unlocked)
                    } else {
                        continuation.resumeWithException(
                            IllegalStateException("Biometrie lieferte keinen Schlüssel"),
                        )
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (continuation.isActive) {
                        continuation.resumeWithException(IllegalStateException(errString.toString()))
                    }
                }

                override fun onAuthenticationFailed() {
                    // Prompt stays open for another attempt.
                }
            }
            val prompt = BiometricPrompt(activity, executor, callback)
            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle("Safeky entsperren")
                .setSubtitle("Biometrie bestätigen")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setNegativeButtonText("Abbrechen")
                .build()
            try {
                prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
            } catch (error: Exception) {
                if (continuation.isActive) {
                    continuation.resumeWithException(error)
                }
            }
        }
    }
}
