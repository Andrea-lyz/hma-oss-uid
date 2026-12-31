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

    /**
     * Checks whether a Settings key name embeds a known hidden installed package.
     * Matches strictly against [hiddenPackages] so whitelist mode has no false positives.
     */
    fun keyMatchesHiddenPackage(
        key: String?,
        hiddenPackages: Set<String>,
    ): Boolean {
        if (key.isNullOrEmpty() || hiddenPackages.isEmpty() || key.length < 5 || !key.contains('.')) {
            return false
        }
        var i = 0
        val len = key.length
        while (i < len) {
            while (i < len && !isPkgChar(key[i])) i++
            val start = i
            while (i < len && isPkgChar(key[i])) i++
            if (i > start) {
                val run = key.substring(start, i)
                if (run.contains('.') && runMatchesHiddenPackage(run, hiddenPackages, allowPrefixTrim = true, allowUnderscoreTrim = true)) {
                    return true
                }
            }
        }
        return false
    }

    /**
     * Structure-aware sanitizer for arbitrary Settings values containing known hidden packages.
     * Performs a fast presence check against [hiddenPackages] before parsing.
     */
    fun sanitizeGenericValue(
        raw: String?,
        hiddenPackages: Set<String>,
    ): FilterResult {
        if (raw.isNullOrEmpty() || hiddenPackages.isEmpty() || raw.length < 5 || !raw.contains('.')) {
            return FilterResult(false, raw.orEmpty())
        }
        if (!containsHiddenPackage(raw, hiddenPackages)) {
            return FilterResult(false, raw)
        }

        val trimmed = raw.trim()
        val pred: (String) -> Boolean = { it in hiddenPackages }

        // 1. JSON object or JSON array
        if ((trimmed.startsWith('{') && trimmed.endsWith('}')) ||
            (trimmed.startsWith('[') && trimmed.endsWith(']') && trimmed.contains('"'))
        ) {
            val parsed = JsonMiniParser(trimmed).parseOrNull()
            if (parsed != null) {
                val sanitized = sanitizeJsonRoot(parsed, hiddenPackages)
                return if (sanitized.changed) {
                    FilterResult(true, sanitized.rendered)
                } else {
                    FilterResult(false, raw)
                }
            }
        }

        // 2. Bracketed non-JSON list, e.g. [com.a/Act,com.b]
        if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
            val inner = trimmed.substring(1, trimmed.length - 1)
            val filtered = filterCommaWithCustom(inner, pred)
            return if (filtered.changed) {
                FilterResult(true, "[${filtered.value}]")
            } else {
                FilterResult(false, raw)
            }
        }

        // 3. Semicolon-separated key=value config, e.g. ver_num=9;video=com.a,com.b
        if (raw.contains(';') && raw.contains('=')) {
            val parts = raw.split(';')
            val out = ArrayList<String>(parts.size)
            var changed = false
            for (part in parts) {
                val eq = part.indexOf('=')
                if (eq > 0) {
                    val k = part.substring(0, eq)
                    val v = part.substring(eq + 1)
                    if (v.contains('.')) {
                        val fv = if (v.contains(',')) {
                            filterCommaWithCustom(v, pred)
                        } else {
                            filterSinglePackage(v, pred)
                        }
                        if (fv.changed) {
                            changed = true
                            if (fv.value.isNotEmpty() || v.isEmpty()) {
                                out.add("$k=${fv.value}")
                            } else {
                                out.add("$k=")
                            }
                            continue
                        }
                    }
                    out.add(part)
                } else if (part.isNotEmpty()) {
                    val pkg = extractPackageOrCustomToken(part)
                    if (pkg != null && pkg in hiddenPackages) {
                        changed = true
                    } else {
                        out.add(part)
                    }
                } else {
                    out.add(part)
                }
            }
            return if (changed) FilterResult(true, out.joinToString(";")) else FilterResult(false, raw)
        }

        // 4. Dash-separated package entries, e.g. com.a:1-com.b:1 or media_button_receiver format
        if (dashPkgSplitRegex.containsMatchIn(raw)) {
            val parts = raw.split(dashPkgSplitRegex)
            val kept = ArrayList<String>(parts.size)
            var changed = false
            for (entry in parts) {
                if (entry.isEmpty()) continue
                val pkg = extractPackageOrCustomToken(entry)
                if (pkg != null && pkg in hiddenPackages) {
                    changed = true
                } else {
                    kept.add(entry)
                }
            }
            return if (changed) FilterResult(true, kept.joinToString("-")) else FilterResult(false, raw)
        }

        // 5. Delimited lists (priority: ';', ',', ':', '|', whitespace/newline)
        if (raw.contains(';')) {
            val res = filterDelimitedPackages(raw, ';', pred)
            if (res.changed) return res
            return FilterResult(false, raw)
        }
        if (raw.contains(',')) {
            val res = filterCommaWithCustom(raw, pred)
            if (res.changed) return res
            return FilterResult(false, raw)
        }
        if (raw.contains(':')) {
            val firstColon = raw.indexOf(':')
            val isSinglePkgFlag = firstColon == raw.lastIndexOf(':') &&
                raw.substring(firstColon + 1).let { it.isNotEmpty() && !it.contains('.') && !it.contains('/') }
            if (isSinglePkgFlag) {
                val pkg = extractPackageToken(raw)
                return if (pkg != null && pkg in hiddenPackages) FilterResult(true, "") else FilterResult(false, raw)
            }
            val res = filterColonSeparatedComponents(raw, pred)
            if (res.changed) return res
            return FilterResult(false, raw)
        }
        if (raw.contains('|')) {
            val res = filterDelimitedPackages(raw, '|', pred)
            if (res.changed) return res
            return FilterResult(false, raw)
        }
        if (raw.any { it.isWhitespace() }) {
            val tokens = raw.split(whitespaceRegex)
            val kept = ArrayList<String>(tokens.size)
            var changed = false
            for (tok in tokens) {
                if (tok.isEmpty()) continue
                val pkg = extractPackageOrCustomToken(tok)
                if (pkg != null && pkg in hiddenPackages) {
                    changed = true
                } else {
                    kept.add(tok)
                }
            }
            return if (changed) FilterResult(true, kept.joinToString(" ")) else FilterResult(false, raw)
        }

        // 6. Single package or component fallback
        val singlePkg = extractPackageOrCustomToken(raw)
        return if (singlePkg != null && singlePkg in hiddenPackages) {
            FilterResult(true, "")
        } else {
            FilterResult(false, raw)
        }
    }

    private val dashPkgSplitRegex = Regex("-(?=[A-Za-z][A-Za-z0-9_]*\\.)")
    private val whitespaceRegex = Regex("\\s+")

    private fun isPkgChar(c: Char): Boolean =
        (c in 'a'..'z') || (c in 'A'..'Z') || (c in '0'..'9') || c == '_' || c == '.'

    private fun isLetter(c: Char): Boolean = (c in 'a'..'z') || (c in 'A'..'Z')

    private fun extractPackageOrCustomToken(entry: String?): String? {
        val trimmed = entry?.trim() ?: return null
        if (trimmed.isEmpty()) return null
        val inner = if (trimmed.startsWith("custom(", ignoreCase = true) && trimmed.endsWith(')')) {
            trimmed.substring(7, trimmed.length - 1)
        } else {
            trimmed
        }
        return extractPackageToken(inner)
    }

    private fun filterCommaWithCustom(
        raw: String,
        shouldHidePackage: (String) -> Boolean,
    ): FilterResult {
        if (raw.isEmpty()) return FilterResult(false, raw)
        val kept = ArrayList<String>()
        var changed = false
        for (part in raw.split(',')) {
            if (part.isEmpty()) continue
            val pkg = extractPackageOrCustomToken(part)
            if (pkg != null && shouldHidePackage(pkg)) {
                changed = true
            } else {
                kept.add(part)
            }
        }
        if (!changed) return FilterResult(false, raw)
        if (kept.isEmpty()) return FilterResult(true, "")
        val joined = kept.joinToString(",")
        val out = if (raw.endsWith(',')) "$joined," else joined
        return FilterResult(true, out)
    }

    private fun containsHiddenPackage(raw: String, hiddenPackages: Set<String>): Boolean {
        var i = 0
        val len = raw.length
        while (i < len) {
            while (i < len && !isPkgChar(raw[i])) i++
            val start = i
            while (i < len && isPkgChar(raw[i])) i++
            if (i > start) {
                val run = raw.substring(start, i)
                if (run.contains('.') && isLetter(run[0]) &&
                    runMatchesHiddenPackage(run, hiddenPackages, allowPrefixTrim = false, allowUnderscoreTrim = false)
                ) {
                    return true
                }
            }
        }
        return false
    }

    private fun runMatchesHiddenPackage(
        run: String,
        hiddenPackages: Set<String>,
        allowPrefixTrim: Boolean,
        allowUnderscoreTrim: Boolean,
    ): Boolean {
        if (checkCandidate(run, hiddenPackages, allowUnderscoreTrim)) return true
        if (allowPrefixTrim) {
            val firstDot = run.indexOf('.')
            if (firstDot > 0) {
                var u = run.indexOf('_')
                while (u in 0 until firstDot) {
                    if (u + 1 < firstDot) {
                        val sub = run.substring(u + 1)
                        if (isLetter(sub[0]) && checkCandidate(sub, hiddenPackages, allowUnderscoreTrim)) {
                            return true
                        }
                    }
                    u = run.indexOf('_', u + 1)
                }
            }
        }
        return false
    }

    private fun checkCandidate(
        cand: String,
        hiddenPackages: Set<String>,
        allowUnderscoreTrim: Boolean,
    ): Boolean {
        if (cand in hiddenPackages) return true
        val firstDot = cand.indexOf('.')
        if (firstDot <= 0) return false
        var dot = cand.indexOf('.', firstDot + 1)
        while (dot > 0) {
            if (cand.substring(0, dot) in hiddenPackages) return true
            dot = cand.indexOf('.', dot + 1)
        }
        if (allowUnderscoreTrim) {
            val lastDot = cand.lastIndexOf('.')
            var u = cand.indexOf('_', lastDot + 1)
            while (u > 0) {
                if (cand.substring(0, u) in hiddenPackages) return true
                u = cand.indexOf('_', u + 1)
            }
        }
        return false
    }

    private sealed class JsonValue {
        data class Obj(val entries: LinkedHashMap<String, JsonValue>) : JsonValue()
        data class Arr(val items: ArrayList<JsonValue>) : JsonValue()
        data class Str(val value: String) : JsonValue()
        data class Raw(val literal: String) : JsonValue()
    }

    private class JsonMiniParser(private val s: String) {
        private var pos = 0

        fun parseOrNull(): JsonValue? {
            skipWs()
            val v = parseValue() ?: return null
            skipWs()
            return if (pos == s.length) v else null
        }

        private fun skipWs() {
            while (pos < s.length && s[pos].isWhitespace()) pos++
        }

        private fun parseValue(): JsonValue? {
            skipWs()
            if (pos >= s.length) return null
            return when (s[pos]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()?.let { JsonValue.Str(it) }
                't' -> matchLiteral("true")
                'f' -> matchLiteral("false")
                'n' -> matchLiteral("null")
                else -> parseNumber()
            }
        }

        private fun parseObject(): JsonValue.Obj? {
            pos++ // '{'
            val map = LinkedHashMap<String, JsonValue>()
            skipWs()
            if (pos < s.length && s[pos] == '}') {
                pos++
                return JsonValue.Obj(map)
            }
            while (pos < s.length) {
                skipWs()
                if (pos >= s.length || s[pos] != '"') return null
                val key = parseString() ?: return null
                skipWs()
                if (pos >= s.length || s[pos] != ':') return null
                pos++
                val value = parseValue() ?: return null
                map[key] = value
                skipWs()
                if (pos >= s.length) return null
                when (s[pos]) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        return JsonValue.Obj(map)
                    }
                    else -> return null
                }
            }
            return null
        }

        private fun parseArray(): JsonValue.Arr? {
            pos++ // '['
            val list = ArrayList<JsonValue>()
            skipWs()
            if (pos < s.length && s[pos] == ']') {
                pos++
                return JsonValue.Arr(list)
            }
            while (pos < s.length) {
                val value = parseValue() ?: return null
                list.add(value)
                skipWs()
                if (pos >= s.length) return null
                when (s[pos]) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        return JsonValue.Arr(list)
                    }
                    else -> return null
                }
            }
            return null
        }

        private fun parseString(): String? {
            if (pos >= s.length || s[pos] != '"') return null
            pos++
            val sb = StringBuilder()
            while (pos < s.length) {
                val c = s[pos++]
                if (c == '"') return sb.toString()
                if (c == '\\') {
                    if (pos >= s.length) return null
                    when (val esc = s[pos++]) {
                        '"', '\\', '/' -> sb.append(esc)
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000C')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> {
                            if (pos + 4 > s.length) return null
                            val hex = s.substring(pos, pos + 4)
                            val code = hex.toIntOrNull(16) ?: return null
                            sb.append(code.toChar())
                            pos += 4
                        }
                        else -> sb.append(esc)
                    }
                } else {
                    sb.append(c)
                }
            }
            return null
        }

        private fun matchLiteral(lit: String): JsonValue.Raw? {
            if (!s.startsWith(lit, pos)) return null
            pos += lit.length
            return JsonValue.Raw(lit)
        }

        private fun parseNumber(): JsonValue.Raw? {
            val start = pos
            if (pos < s.length && s[pos] == '-') pos++
            if (pos >= s.length || !s[pos].isDigit()) return null
            while (pos < s.length && s[pos].isDigit()) pos++
            if (pos < s.length && s[pos] == '.') {
                pos++
                if (pos >= s.length || !s[pos].isDigit()) return null
                while (pos < s.length && s[pos].isDigit()) pos++
            }
            if (pos < s.length && (s[pos] == 'e' || s[pos] == 'E')) {
                pos++
                if (pos < s.length && (s[pos] == '+' || s[pos] == '-')) pos++
                if (pos >= s.length || !s[pos].isDigit()) return null
                while (pos < s.length && s[pos].isDigit()) pos++
            }
            return JsonValue.Raw(s.substring(start, pos))
        }
    }

    private data class JsonSanitizeOutcome(val changed: Boolean, val rendered: String)

    private val pkgFieldKeys = setOf(
        "package", "packagename", "pkg", "pkgname", "pkg_name", "package_name", "targetpackage", "component",
    )

    private fun jsonObjMatchesHidden(obj: JsonValue.Obj, hiddenPackages: Set<String>): Boolean {
        var sawPkgField = false
        for ((k, v) in obj.entries) {
            if (k.lowercase() in pkgFieldKeys && v is JsonValue.Str) {
                sawPkgField = true
                val tok = extractPackageOrCustomToken(v.value)
                if (tok != null && tok in hiddenPackages) return true
            }
        }
        if (sawPkgField) return false
        for ((_, v) in obj.entries) {
            if (v is JsonValue.Str) {
                val tok = extractPackageOrCustomToken(v.value)
                if (tok != null && tok in hiddenPackages) return true
            }
        }
        return false
    }

    private fun sanitizeJsonNode(
        node: JsonValue,
        hiddenPackages: Set<String>,
        isRoot: Boolean,
    ): Pair<Boolean, JsonValue?> {
        when (node) {
            is JsonValue.Arr -> {
                val out = ArrayList<JsonValue>(node.items.size)
                var changed = false
                for (item in node.items) {
                    when (item) {
                        is JsonValue.Str -> {
                            val tok = extractPackageOrCustomToken(item.value)
                            if (tok != null && tok in hiddenPackages) {
                                changed = true
                            } else {
                                out.add(item)
                            }
                        }
                        is JsonValue.Obj -> {
                            if (jsonObjMatchesHidden(item, hiddenPackages)) {
                                changed = true
                            } else {
                                val (c, next) = sanitizeJsonNode(item, hiddenPackages, false)
                                if (c) changed = true
                                if (next != null) out.add(next)
                            }
                        }
                        else -> {
                            val (c, next) = sanitizeJsonNode(item, hiddenPackages, false)
                            if (c) changed = true
                            if (next != null) out.add(next)
                        }
                    }
                }
                return changed to if (changed) JsonValue.Arr(out) else node
            }
            is JsonValue.Obj -> {
                if (isRoot && jsonObjMatchesHidden(node, hiddenPackages)) {
                    val hasNestedCollection = node.entries.values.any { it is JsonValue.Arr || it is JsonValue.Obj }
                    if (!hasNestedCollection) {
                        return true to null
                    }
                }
                val out = LinkedHashMap<String, JsonValue>(node.entries.size)
                var changed = false
                for ((k, v) in node.entries) {
                    if (keyMatchesHiddenPackage(k, hiddenPackages)) {
                        changed = true
                        continue
                    }
                    when (v) {
                        is JsonValue.Str -> {
                            val tok = extractPackageOrCustomToken(v.value)
                            if (tok != null && tok in hiddenPackages) {
                                changed = true
                                if (isRoot && node.entries.values.none { it is JsonValue.Arr || it is JsonValue.Obj }) {
                                    return true to null
                                }
                                out[k] = JsonValue.Str("")
                            } else {
                                out[k] = v
                            }
                        }
                        else -> {
                            val (c, next) = sanitizeJsonNode(v, hiddenPackages, false)
                            if (c) changed = true
                            if (next != null) out[k] = next
                        }
                    }
                }
                return changed to if (changed) JsonValue.Obj(out) else node
            }
            else -> return false to node
        }
    }

    private fun sanitizeJsonRoot(root: JsonValue, hiddenPackages: Set<String>): JsonSanitizeOutcome {
        val (changed, next) = sanitizeJsonNode(root, hiddenPackages, true)
        if (!changed) return JsonSanitizeOutcome(false, "")
        if (next == null) return JsonSanitizeOutcome(true, "")
        val sb = StringBuilder()
        writeJson(next, sb)
        return JsonSanitizeOutcome(true, sb.toString())
    }

    private fun writeJson(value: JsonValue, sb: StringBuilder) {
        when (value) {
            is JsonValue.Raw -> sb.append(value.literal)
            is JsonValue.Str -> {
                sb.append('"')
                for (c in value.value) {
                    when (c) {
                        '"' -> sb.append("\\\"")
                        '\\' -> sb.append("\\\\")
                        '\b' -> sb.append("\\b")
                        '\u000C' -> sb.append("\\f")
                        '\n' -> sb.append("\\n")
                        '\r' -> sb.append("\\r")
                        '\t' -> sb.append("\\t")
                        else -> if (c < ' ') {
                            sb.append("\\u").append(c.code.toString(16).padStart(4, '0'))
                        } else {
                            sb.append(c)
                        }
                    }
                }
                sb.append('"')
            }
            is JsonValue.Arr -> {
                sb.append('[')
                value.items.forEachIndexed { idx, item ->
                    if (idx > 0) sb.append(',')
                    writeJson(item, sb)
                }
                sb.append(']')
            }
            is JsonValue.Obj -> {
                sb.append('{')
                var first = true
                for ((k, v) in value.entries) {
                    if (!first) sb.append(',')
                    first = false
                    writeJson(JsonValue.Str(k), sb)
                    sb.append(':')
                    writeJson(v, sb)
                }
                sb.append('}')
            }
        }
    }
}
