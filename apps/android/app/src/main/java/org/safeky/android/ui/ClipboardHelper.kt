// SPDX-License-Identifier: GPL-3.0-or-later
package org.safeky.android.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Handler
import android.os.Looper

/** Copies secrets and clears the clipboard after 30 seconds (best effort). */
object ClipboardHelper {
    private const val CLEAR_DELAY_MS = 30_000L
    private val handler = Handler(Looper.getMainLooper())

    fun copy(context: Context, label: String, value: String, sensitive: Boolean = true) {
        val manager = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        manager.setPrimaryClip(ClipData.newPlainText(label, value))
        if (!sensitive) return
        handler.postDelayed(
            {
                val current = manager.primaryClip
                val currentText = if (current != null && current.itemCount > 0) {
                    current.getItemAt(0).coerceToText(context).toString()
                } else {
                    null
                }
                if (currentText == value) {
                    manager.setPrimaryClip(ClipData.newPlainText("Safeky", ""))
                }
            },
            CLEAR_DELAY_MS,
        )
    }
}
