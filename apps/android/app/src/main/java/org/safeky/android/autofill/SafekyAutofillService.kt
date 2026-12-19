// SPDX-License-Identifier: GPL-3.0-or-later
package org.safeky.android.autofill

import android.app.assist.AssistStructure
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.safeky.android.SafekyApplication
import org.safeky.android.R

/**
 * Local-only Android Autofill service.
 *
 * Only fills web forms whose `webDomain` matches a stored login URL host
 * exactly (case-insensitive). When the vault is locked no datasets are
 * offered. Saving from autofill is intentionally not implemented yet.
 */
class SafekyAutofillService : AutofillService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }
        val fields = parseStructure(structure)
        val domain = fields.webDomain
        if (domain.isNullOrEmpty() || (fields.usernameIds.isEmpty() && fields.passwordIds.isEmpty())) {
            callback.onSuccess(null)
            return
        }
        val app = application as? SafekyApplication
        if (app == null) {
            callback.onSuccess(null)
            return
        }
        scope.launch {
            val logins = runCatching { app.repository.findLoginsForDomain(domain) }
                .getOrDefault(emptyList())
            val response = if (logins.isEmpty()) null else buildResponse(logins, fields)
            withContext(Dispatchers.Main) {
                callback.onSuccess(response)
            }
        }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        callback.onSuccess()
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    @Suppress("DEPRECATION")
    private fun buildResponse(
        logins: List<org.safeky.android.data.AutofillLogin>,
        fields: FieldIds,
    ): FillResponse? {
        val builder = FillResponse.Builder()
        var added = 0
        for (login in logins) {
            if (login.username.isEmpty() && login.password.isEmpty()) continue
            val presentation = RemoteViews(packageName, R.layout.autofill_dataset)
            presentation.setTextViewText(
                R.id.autofill_title,
                login.title.ifBlank { "Safeky-Login" },
            )
            presentation.setTextViewText(
                R.id.autofill_subtitle,
                login.username.ifBlank { "Passwort" },
            )
            val dataset = Dataset.Builder(presentation)
            var hasValue = false
            if (login.username.isNotEmpty()) {
                for (id in fields.usernameIds) {
                    dataset.setValue(id, AutofillValue.forText(login.username))
                    hasValue = true
                }
            }
            if (login.password.isNotEmpty()) {
                for (id in fields.passwordIds) {
                    dataset.setValue(id, AutofillValue.forText(login.password))
                    hasValue = true
                }
            }
            if (!hasValue) continue
            builder.addDataset(dataset.build())
            added += 1
            if (added >= MAX_DATASETS) break
        }
        return if (added == 0) null else builder.build()
    }

    private data class FieldIds(
        val usernameIds: MutableList<AutofillId>,
        val passwordIds: MutableList<AutofillId>,
        var webDomain: String?,
    )

    private fun parseStructure(structure: AssistStructure): FieldIds {
        val result = FieldIds(mutableListOf(), mutableListOf(), null)
        for (windowIndex in 0 until structure.windowNodeCount) {
            val root = structure.getWindowNodeAt(windowIndex).rootViewNode
            visitNode(root, result, 0)
        }
        return result
    }

    private fun visitNode(node: AssistStructure.ViewNode, result: FieldIds, depth: Int) {
        if (depth > MAX_TREE_DEPTH) return
        if (result.webDomain == null) {
            val domain = node.webDomain?.trim()?.lowercase()
            if (!domain.isNullOrEmpty()) result.webDomain = domain
        }
        val autofillId = node.autofillId
        if (autofillId != null) {
            val hints = node.autofillHints
                ?.map { it.lowercase() }
                ?.toSet()
                .orEmpty()
            if (hints.contains(View.AUTOFILL_HINT_PASSWORD)) {
                if (!result.passwordIds.contains(autofillId)) {
                    result.passwordIds.add(autofillId)
                }
            } else if (hints.contains(View.AUTOFILL_HINT_USERNAME) ||
                hints.contains(View.AUTOFILL_HINT_EMAIL_ADDRESS)
            ) {
                if (!result.usernameIds.contains(autofillId)) {
                    result.usernameIds.add(autofillId)
                }
            }
        }
        for (index in 0 until node.childCount) {
            node.getChildAt(index)?.let { visitNode(it, result, depth + 1) }
        }
    }

    private companion object {
        const val MAX_DATASETS = 10
        const val MAX_TREE_DEPTH = 64
    }
}
