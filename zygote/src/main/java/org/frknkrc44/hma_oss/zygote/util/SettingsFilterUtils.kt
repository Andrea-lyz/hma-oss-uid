package org.frknkrc44.hma_oss.zygote.util

/**
 * Pure string filters for colon-separated Android Settings.Secure entries
 * (enabled_accessibility_services, enabled_notification_listeners,
 * enabled_input_methods, default_input_method, input_methods_subtype_history).
 */
internal object SettingsFilterUtils {
    data class FilterResult(val changed: Boolean, val value: String)

    fun extractPackageFromEntry(entry: String?): String? {
        val trimmed = entry?.trim() ?: return null
        if (trimmed.isEmpty()) return null
        val pkg = trimmed.substringBefore('/').substringBefore(';').trim()
        return pkg.takeIf { it.isNotEmpty() }
    }

    fun filterColonSeparatedComponents(
        raw: String?,
        shouldHidePackage: (String) -> Boolean,
    ): FilterResult {
        if (raw.isNullOrEmpty()) return FilterResult(false, raw.orEmpty())
        val kept = ArrayList<String>()
        var changed = false
        for (part in raw.split(':')) {
            if (part.isEmpty()) continue
            val pkg = extractPackageFromEntry(part)
            if (pkg != null && shouldHidePackage(pkg)) {
                changed = true
            } else {
                kept.add(part)
            }
        }
        return if (changed) FilterResult(true, kept.joinToString(":")) else FilterResult(false, raw)
    }

    fun filterSubtypeHistory(
        raw: String?,
        fallbackImeId: String?,
        shouldHidePackage: (String) -> Boolean,
    ): FilterResult {
        val filtered = filterColonSeparatedComponents(raw, shouldHidePackage)
        if (!filtered.changed) return filtered
        if (filtered.value.isNotEmpty() || fallbackImeId.isNullOrEmpty()) return filtered
        return FilterResult(true, "$fallbackImeId;-1")
    }
}
