// SPDX-License-Identifier: GPL-3.0-or-later
package org.safeky.android.data

import android.content.Context
import android.os.Build
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Local theme selection. Mirrors the shared Safeky design tokens. */
enum class ThemeMode(val label: String) {
    SYSTEM("System"),
    LIGHT("Hell"),
    DARK("Dunkel"),
    HIGH_CONTRAST("Hoher Kontrast"),
}

/** Supported local import formats. */
enum class ImportFormat(val label: String) {
    BITWARDEN_JSON("Bitwarden JSON"),
    CSV("CSV (Chrome/Edge/Firefox/LastPass/1Password)"),
    KDBX("KeePass KDBX"),
    ONEPUX("1Password 1PUX"),
}

data class AppPreferences(
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    val autoLockMinutes: Int = 15,
    val deviceName: String = "Android-Gerät",
    val biometricEnabled: Boolean = false,
)

/** Device-local settings stored in SharedPreferences. Never synced. */
class AppSettings(context: Context) {
    private val prefs = context.applicationContext
        .getSharedPreferences("safeky_settings", Context.MODE_PRIVATE)

    private val _preferences = MutableStateFlow(load())
    val preferences: StateFlow<AppPreferences> = _preferences.asStateFlow()

    private fun load(): AppPreferences {
        val defaultDeviceName = Build.MODEL?.trim().orEmpty().ifEmpty { "Android-Gerät" }
        val theme = runCatching {
            ThemeMode.valueOf(prefs.getString(KEY_THEME, ThemeMode.SYSTEM.name) ?: ThemeMode.SYSTEM.name)
        }.getOrDefault(ThemeMode.SYSTEM)
        val autoLock = prefs.getInt(KEY_AUTO_LOCK, 15).coerceIn(0, 1440)
        val deviceName = prefs.getString(KEY_DEVICE_NAME, null)?.trim().orEmpty().ifEmpty { defaultDeviceName }
        return AppPreferences(
            themeMode = theme,
            autoLockMinutes = autoLock,
            deviceName = deviceName,
            biometricEnabled = prefs.getBoolean(KEY_BIOMETRIC, false),
        )
    }

    fun setThemeMode(mode: ThemeMode) {
        prefs.edit().putString(KEY_THEME, mode.name).apply()
        _preferences.value = _preferences.value.copy(themeMode = mode)
    }

    fun setAutoLockMinutes(minutes: Int) {
        val clamped = minutes.coerceIn(0, 1440)
        prefs.edit().putInt(KEY_AUTO_LOCK, clamped).apply()
        _preferences.value = _preferences.value.copy(autoLockMinutes = clamped)
    }

    fun setDeviceName(name: String) {
        val trimmed = name.trim().ifEmpty { "Android-Gerät" }
        prefs.edit().putString(KEY_DEVICE_NAME, trimmed).apply()
        _preferences.value = _preferences.value.copy(deviceName = trimmed)
    }

    fun setBiometricEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_BIOMETRIC, enabled).apply()
        _preferences.value = _preferences.value.copy(biometricEnabled = enabled)
    }

    private companion object {
        const val KEY_THEME = "theme_mode"
        const val KEY_AUTO_LOCK = "auto_lock_minutes"
        const val KEY_DEVICE_NAME = "device_name"
        const val KEY_BIOMETRIC = "biometric_enabled"
    }
}
