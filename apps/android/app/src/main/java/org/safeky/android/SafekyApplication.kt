// SPDX-License-Identifier: GPL-3.0-or-later
package org.safeky.android

import android.app.Application
import android.os.Handler
import android.os.Looper
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import org.safeky.android.data.AppSettings
import org.safeky.android.data.VaultRepository

class SafekyApplication : Application() {
    lateinit var settings: AppSettings
        private set
    lateinit var repository: VaultRepository
        private set

    private val handler = Handler(Looper.getMainLooper())
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val autoLockRunnable = Runnable {
        scope.launch { repository.lock() }
    }

    override fun onCreate() {
        super.onCreate()
        settings = AppSettings(this)
        repository = VaultRepository(this, settings)
        ProcessLifecycleOwner.get().lifecycle.addObserver(
            object : DefaultLifecycleObserver {
                override fun onStart(owner: LifecycleOwner) {
                    handler.removeCallbacks(autoLockRunnable)
                }

                override fun onStop(owner: LifecycleOwner) {
                    val minutes = settings.preferences.value.autoLockMinutes
                    if (minutes <= 0) return
                    handler.removeCallbacks(autoLockRunnable)
                    handler.postDelayed(autoLockRunnable, minutes * 60_000L)
                }
            },
        )
    }
}
