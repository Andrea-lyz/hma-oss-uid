package org.frknkrc44.hma_oss.zygote.util

/**
 * Pure string filters for Android Settings entries (secure, global, system) so
 * default sanitization stays consistent with framework hiding hooks even when
 * user-configured settings presets are disabled.
 */
internal object SettingsFilterUtils {
    data class FilterResult(val changed: Boolean, val value: String)

    private val mediaButtonSplitRegex = Regex("-(?=[A-Za-z][A-Za-z0-9_.]*/)")

    fun extractPackageFromEntry(entry: String?): String? {
        val trimmed = entry?.trim() ?: return null
        if (trimmed.isEmpty()) return null
        val pkg = trimmed.substringBefore('/').substringBefore(';').trim()
        return pkg.takeIf { it.isNotEmpty() }
    }

    private fun extractPackageToken(entry: String?): String? {
        val trimmed = entry?.trim() ?: return null
        if (trimmed.isEmpty()) return null
        val pkg = trimmed
            .substringBefore('/')
            .substringBefore(';')
            .substringBefore(':')
            .substringBefore('#')
            .substringBefore(',')
            .trim()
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

    fun filterQsTiles(
        raw: String?,
        shouldHidePackage: (String) -> Boolean,
    ): FilterResult {
        if (raw.isNullOrEmpty()) return FilterResult(false, raw.orEmpty())
        val kept = ArrayList<String>()
        var changed = false
        for (part in raw.split(',')) {
            if (part.isEmpty()) continue
            val trimmed = part.trim()
            val isCustom = trimmed.startsWith("custom(", ignoreCase = true) && trimmed.endsWith(')')
            if (isCustom) {
                val inner = trimmed.substring(7, trimmed.length - 1)
                val pkg = extractPackageFromEntry(inner)
                if (pkg != null && shouldHidePackage(pkg)) {
                    changed = true
                    continue
                }
            }
            kept.add(part)
        }
        return if (changed) FilterResult(true, kept.joinToString(",")) else FilterResult(false, raw)
    }

    fun filterMediaButtonReceiver(
        raw: String?,
        shouldHidePackage: (String) -> Boolean,
    ): FilterResult {
        if (raw.isNullOrEmpty()) return FilterResult(false, raw.orEmpty())
        val kept = ArrayList<String>()
        var changed = false
        for (entry in raw.split(mediaButtonSplitRegex)) {
            if (entry.isEmpty()) continue
            val pkg = extractPackageToken(entry)
            if (pkg != null && shouldHidePackage(pkg)) {
                changed = true
            } else {
                kept.add(entry)
            }
        }
        return if (changed) FilterResult(true, kept.joinToString("-")) else FilterResult(false, raw)
    }

    fun filterDelimitedPackages(
        raw: String?,
        delimiter: Char,
        shouldHidePackage: (String) -> Boolean,
    ): FilterResult {
        if (raw.isNullOrEmpty()) return FilterResult(false, raw.orEmpty())
        val kept = ArrayList<String>()
        var changed = false
        for (part in raw.split(delimiter)) {
            if (part.isEmpty()) continue
            val pkg = extractPackageToken(part)
            if (pkg != null && shouldHidePackage(pkg)) {
                changed = true
            } else {
                kept.add(part)
            }
        }
        if (!changed) return FilterResult(false, raw)
        if (kept.isEmpty()) return FilterResult(true, "")
        val joined = kept.joinToString(delimiter.toString())
        val out = if (raw.endsWith(delimiter)) "$joined$delimiter" else joined
        return FilterResult(true, out)
    }

    fun filterSinglePackage(
        raw: String?,
        shouldHidePackage: (String) -> Boolean,
    ): FilterResult {
        val pkg = extractPackageFromEntry(raw) ?: return FilterResult(false, raw.orEmpty())
        return if (shouldHidePackage(pkg)) FilterResult(true, "") else FilterResult(false, raw.orEmpty())
    }
}
