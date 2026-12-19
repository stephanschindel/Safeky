// SPDX-License-Identifier: GPL-3.0-or-later
package org.safeky.android.data

import android.content.Context
import android.os.Build
import android.util.Base64
import java.security.SecureRandom
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject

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

/** Known sync peer (device id + learned iroh endpoint and address hints). */
data class SyncPeer(
    val deviceId: String,
    val label: String,
    val endpointId: String,
    val addresses: List<String>,
)

data class AppPreferences(
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    val autoLockMinutes: Int = 15,
    val deviceName: String = "Android-Gerät",
    val biometricEnabled: Boolean = false,
    val relayUrls: List<String> = emptyList(),
    val peers: List<SyncPeer> = emptyList(),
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
        val relays = prefs.getString(KEY_RELAYS, null)
            ?.lines()
            ?.map { it.trim() }
            ?.filter { it.isNotEmpty() }
            .orEmpty()
        return AppPreferences(
            themeMode = theme,
            autoLockMinutes = autoLock,
            deviceName = deviceName,
            biometricEnabled = prefs.getBoolean(KEY_BIOMETRIC, false),
            relayUrls = relays,
            peers = parsePeers(prefs.getString(KEY_PEERS, null)),
        )
    }

    private fun parsePeers(raw: String?): List<SyncPeer> {
        if (raw.isNullOrBlank()) return emptyList()
        return runCatching {
            val array = JSONArray(raw)
            (0 until array.length()).mapNotNull { index ->
                val item = array.optJSONObject(index) ?: return@mapNotNull null
                val addressesArray = item.optJSONArray("addresses") ?: JSONArray()
                val addresses = (0 until addressesArray.length()).mapNotNull { addrIndex ->
                    addressesArray.optString(addrIndex).takeIf { it.isNotBlank() }
                }
                SyncPeer(
                    deviceId = item.optString("deviceId"),
                    label = item.optString("label"),
                    endpointId = item.optString("endpointId"),
                    addresses = addresses,
                )
            }.filter { it.deviceId.isNotBlank() && it.endpointId.isNotBlank() }
        }.getOrDefault(emptyList())
    }

    private fun storePeers(peers: List<SyncPeer>) {
        val array = JSONArray()
        peers.forEach { peer ->
            val item = JSONObject()
            item.put("deviceId", peer.deviceId)
            item.put("label", peer.label)
            item.put("endpointId", peer.endpointId)
            item.put("addresses", JSONArray(peer.addresses))
            array.put(item)
        }
        prefs.edit().putString(KEY_PEERS, array.toString()).apply()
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

    fun setRelayUrls(relays: List<String>) {
        val clean = relays.map { it.trim() }.filter { it.isNotEmpty() }
        prefs.edit().putString(KEY_RELAYS, clean.joinToString("\n")).apply()
        _preferences.value = _preferences.value.copy(relayUrls = clean)
    }

    fun addOrUpdatePeer(peer: SyncPeer) {
        val peers = _preferences.value.peers.filterNot { it.deviceId == peer.deviceId } + peer
        storePeers(peers)
        _preferences.value = _preferences.value.copy(peers = peers)
    }

    fun removePeer(deviceId: String) {
        val peers = _preferences.value.peers.filterNot { it.deviceId == deviceId }
        storePeers(peers)
        _preferences.value = _preferences.value.copy(peers = peers)
    }

    /**
     * Stable 32-byte iroh transport key (not a vault secret). Generated once
     * and stored in app-private preferences so the endpoint id stays stable.
     */
    fun transportKey(): ByteArray {
        prefs.getString(KEY_TRANSPORT_KEY, null)?.let { stored ->
            val decoded = runCatching { Base64.decode(stored, Base64.NO_WRAP) }.getOrNull()
            if (decoded != null && decoded.size == 32) return decoded
        }
        val key = ByteArray(32)
        SecureRandom().nextBytes(key)
        prefs.edit()
            .putString(KEY_TRANSPORT_KEY, Base64.encodeToString(key, Base64.NO_WRAP))
            .apply()
        return key
    }

    private companion object {
        const val KEY_THEME = "theme_mode"
        const val KEY_AUTO_LOCK = "auto_lock_minutes"
        const val KEY_DEVICE_NAME = "device_name"
        const val KEY_BIOMETRIC = "biometric_enabled"
        const val KEY_RELAYS = "relay_urls"
        const val KEY_PEERS = "sync_peers"
        const val KEY_TRANSPORT_KEY = "transport_key"
    }
}
