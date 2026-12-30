package org.frknkrc44.hma_oss.zygote.hook

import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import icu.nullptr.hidemyapplist.common.Constants
import org.frknkrc44.hma_oss.zygote.util.ContentProviderUtils.getOverriddenDatabaseName
import org.frknkrc44.hma_oss.zygote.util.ContextUtils.application
import org.frknkrc44.hma_oss.zygote.util.Logcat.logD
import org.frknkrc44.hma_oss.zygote.util.ServiceUtils.binderLocalScope
import org.frknkrc44.hma_oss.zygote.util.SettingsFilterUtils
import org.frknkrc44.hma_oss.zygote.util.ZLUtils.dumpArgs
import org.frknkrc44.hma_oss.zygote.util.ZLUtils.setArgument
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.CONTENT_PROVIDER_TRANSPORT_CLASS

class ContentProviderHook : IFrameworkHook {
    override val TAG = "ContentProviderHook"

    private companion object {
        // keys used between hook stages
        const val AUTHORITY_NAME = "settings"
        const val KEY_ID = "_id"
        const val KEY_NAME = "name"
        const val KEY_VALUE = "value"

        const val SHARED_DATA_CALLER = "caller"
        const val SHARED_DATA_DATABASE = "database"
        const val SHARED_DATA_ORIG_PROJ = "origProj"
        const val SHARED_DATA_METHOD = "method"

        val validCallMethods = arrayOf("GET", "LIST")
        val validDBs = arrayOf(
            Constants.SETTINGS_GLOBAL,
            Constants.SETTINGS_SECURE,
            Constants.SETTINGS_SYSTEM,
        )

        val defaultSanitizedSecureKeys = setOf(
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
            Settings.Secure.ACCESSIBILITY_ENABLED,
            Settings.Secure.TOUCH_EXPLORATION_ENABLED,
            Constants.ENABLED_NOTIFICATION_LISTENERS,
            Constants.ENABLED_NOTIFICATION_ASSISTANT,
            Settings.Secure.ENABLED_INPUT_METHODS,
            Settings.Secure.DEFAULT_INPUT_METHOD,
            Constants.INPUT_METHODS_SUBTYPE_HISTORY,
        )
    }

    @Suppress("UNCHECKED_CAST")
    override fun load() {
        hooker.apply {
            // This code is so messy that I AM barely able to handle
            hookBeforeNAfter(
                CONTENT_PROVIDER_TRANSPORT_CLASS,
                "query",
                hookBefore = hookBefore@{ _, frame, hookData ->
                    val callingApps = getPackagesForUidLocal()
                    val caller = callingApps.firstOrNull {
                        service.isAnySettingsReplacementsEnabled(it)
                    } ?: callingApps.firstOrNull {
                        service.isHookEnabled(it)
                    } ?: return@hookBefore hookData.doSkipAfter()

                    val args = frame.dumpArgs()

                    val uriIdx = args.indexOfFirst { it is Uri }
                    if (uriIdx < 0) return@hookBefore hookData.doSkipAfter()
                    val uri = args[uriIdx] as Uri

                    if (uri.authority?.substringAfterLast('@') != AUTHORITY_NAME)
                        return@hookBefore hookData.doSkipAfter()

                    val segments = uri.pathSegments.ifEmpty { return@hookBefore hookData.doSkipAfter() }

                    val database = segments[0]
                    if (database !in validDBs) return@hookBefore hookData.doSkipAfter()

                    if (!service.isAnySettingsReplacementsEnabled(caller) &&
                        database != Constants.SETTINGS_SECURE) {
                        return@hookBefore hookData.doSkipAfter()
                    }

                    val projection = args[uriIdx + 1] as? Array<String>

                    val isNoKeysSpecified = projection.isNullOrEmpty()
                    val hasId = isNoKeysSpecified || KEY_ID in projection
                    val hasName = isNoKeysSpecified || KEY_NAME in projection
                    val hasValue = isNoKeysSpecified || KEY_VALUE in projection
                    if (!hasId && !hasName && !hasValue) {
                        logD(TAG) { "@spoofSettings QUERY-b invalid query: $caller" }

                        return@hookBefore hookData.doSkipAfter()
                    }

                    hookData.sharedData[SHARED_DATA_CALLER] = caller
                    hookData.sharedData[SHARED_DATA_DATABASE] = database
                    hookData.sharedData[SHARED_DATA_ORIG_PROJ] = if (isNoKeysSpecified) null else projection

                    logD(TAG) {
                        "@spoofSettings QUERY-b in $caller: $uri, ${projection.contentToString()}"
                    }

                    if (projection != null && (!hasName || !hasValue)) {
                        val cols = projection.toMutableList()

                        if (!hasName) cols += KEY_NAME
                        if (!hasValue) cols += KEY_VALUE

                        frame.setArgument(uriIdx + 1, cols.toTypedArray())
                    }
                },
                hookAfter = hookAfter@{ _, _, hookData ->
                    val result = hookData.result as? Cursor ?: return@hookAfter

                    val caller = hookData.sharedData[SHARED_DATA_CALLER] as String
                    val database = hookData.sharedData[SHARED_DATA_DATABASE] as String
                    val origProj = hookData.sharedData[SHARED_DATA_ORIG_PROJ] as? Array<String>
                        ?: Array(result.columnCount) { result.getColumnName(it) }

                    val nameIdx = result.getColumnIndex(KEY_NAME)
                    val valueIdx = result.getColumnIndex(KEY_VALUE)
                    if (nameIdx < 0 || valueIdx < 0) return@hookAfter

                    val names = origProj.toList()
                    val rows = ArrayList<MutableList<Any?>>()

                    var filteredEntryCount = 0
                    result.use {
                        while (it.moveToNext()) {
                            val name = it.getString(nameIdx) ?: continue
                            val realVal = it.getString(valueIdx)
                            val (replaced, spoofed) = resolveSetting(caller, database, name, realVal)
                            val outValue = if (replaced) {
                                logD(TAG) { "@spoofSettings SK_QUERY $name in $database replaced for $caller" }
                                filteredEntryCount++
                                spoofed
                            } else {
                                realVal
                            }

                            if (replaced && outValue == null) continue

                            rows.add(names.map { key ->
                                when (key) {
                                    KEY_NAME -> name
                                    KEY_VALUE -> outValue
                                    else -> resolveColumnValue(result, key)
                                }
                            }.toMutableList())
                        }
                    }

                    if (filteredEntryCount > 0) {
                        logD(TAG) { "@spoofSettings QUERY-a $filteredEntryCount entries in $database replaced for $caller" }
                        service.increaseSettingsFilterCount(caller, filteredEntryCount)
                    }

                    hookData.result = MatrixCursor(names.toTypedArray(), rows.size).apply {
                        rows.forEach { addRow(it) }
                    }
                },
            )

            hookBeforeNAfter(
                CONTENT_PROVIDER_TRANSPORT_CLASS,
                "call",
                hookBefore = hookBefore@{ _, frame, hookData ->
                    val callingApps = getPackagesForUidLocal()
                    val caller = callingApps.firstOrNull {
                        service.isAnySettingsReplacementsEnabled(it)
                    } ?: callingApps.firstOrNull {
                        service.isHookEnabled(it)
                    } ?: return@hookBefore hookData.doSkipAfter()

                    val args = frame.dumpArgs()

                    val methodIdx = args.indexOfFirst {
                        it is String && findCallRequestIsCorrect(it)
                    }
                    if (methodIdx < 1) return@hookBefore hookData.doSkipAfter()

                    val authority = args[methodIdx - 1] as? String
                    if (authority?.substringAfterLast('@') != AUTHORITY_NAME)
                        return@hookBefore hookData.doSkipAfter()

                    val method = args[methodIdx] as String
                    val database = method.substringAfter('_')

                    val name = args[methodIdx + 1] as? String

                    if (method.startsWith("GET_") && name == null) {
                        return@hookBefore hookData.doSkipAfter()
                    }

                    if (!service.isAnySettingsReplacementsEnabled(caller)) {
                        if (database != Constants.SETTINGS_SECURE) {
                            return@hookBefore hookData.doSkipAfter()
                        }
                        if (method.startsWith("GET_") && name !in defaultSanitizedSecureKeys) {
                            return@hookBefore hookData.doSkipAfter()
                        }
                    }

                    hookData.sharedData[SHARED_DATA_CALLER] = caller
                    hookData.sharedData[SHARED_DATA_METHOD] = method
                    hookData.sharedData[SHARED_DATA_DATABASE] = database
                    hookData.sharedData[KEY_NAME] = name
                },
                hookAfter = hookAfter@{ _, _, hookData ->
                    val caller = hookData.sharedData[SHARED_DATA_CALLER] as String
                    val method = hookData.sharedData[SHARED_DATA_METHOD] as String
                    val database = hookData.sharedData[SHARED_DATA_DATABASE] as String
                    val name = hookData.sharedData[KEY_NAME] as? String

                    logD(TAG) { "@spoofSettings CALL received caller: $caller, method: $method, name: $name" }

                    when (method) {
                        "GET_global", "GET_secure", "GET_system" -> {
                            val returnVal = hookData.result as? Bundle
                            val realValue = returnVal?.getString(Settings.NameValueTable.VALUE)
                            if (name != null && realValue != null) {
                                val (replaced, spoofed) = resolveSetting(caller, database, name, realValue)
                                if (replaced) {
                                    logD(TAG) { "@spoofSettings CALL $name in $database replaced for $caller" }
                                    Bundle(returnVal).apply {
                                        putString(Settings.NameValueTable.VALUE, spoofed)
                                        hookData.result = this
                                    }

                                    service.increaseSettingsFilterCount(caller)
                                }
                            }
                        }
                        "LIST_global", "LIST_secure", "LIST_system" -> {
                            val returnVal = hookData.result as? Bundle ?: return@hookAfter
                            val lines = returnVal.getStringArrayList("result_settings_list") ?: return@hookAfter

                            val out = ArrayList<String>(lines.size)
                            var filteredEntryCount = 0
                            for (line in lines) {
                                val sep = line.indexOf('=')
                                if (sep <= 0) {
                                    out.add(line)
                                    continue
                                }

                                val key = line.substring(0, sep)
                                val realVal = line.substring(sep + 1)
                                val (replaced, spoofed) = resolveSetting(caller, database, key, realVal)
                                if (replaced) {
                                    filteredEntryCount++
                                    if (spoofed != null) out.add("$key=$spoofed")
                                } else {
                                    out.add(line)
                                }
                            }

                            if (filteredEntryCount > 0) {
                                service.increaseSettingsFilterCount(caller, filteredEntryCount)
                                returnVal.putStringArrayList("result_settings_list", out)
                                hookData.result = returnVal
                            }
                        }
                    }
                }
            )
        }
    }

    private fun findCallRequestIsCorrect(arg: String) = arg.split('_').let {
        it.size == 2 && it[0] in validCallMethods && it[1] in validDBs
    }

    private fun resolveSetting(
        caller: String,
        database: String,
        name: String,
        realValue: String?,
    ): Pair<Boolean, String?> {
        val dbName = getOverriddenDatabaseName(database, name)
        val repl = service.getSpoofedSetting(caller, name, dbName)
        if (repl != null) {
            return true to repl.value
        }

        // Default hidden-package sanitization for Settings.Secure so Settings values stay
        // consistent with AccessibilityHook and ImmHook even when presets are not enabled.
        if (dbName != Constants.SETTINGS_SECURE || !service.isHookEnabled(caller)) {
            return false to null
        }

        return when (name) {
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
            Constants.ENABLED_NOTIFICATION_LISTENERS,
            Constants.ENABLED_NOTIFICATION_ASSISTANT -> {
                val res = SettingsFilterUtils.filterColonSeparatedComponents(realValue) { pkg ->
                    service.shouldHide(caller, pkg)
                }
                if (res.changed) true to res.value else false to null
            }
            Settings.Secure.ACCESSIBILITY_ENABLED,
            Settings.Secure.TOUCH_EXPLORATION_ENABLED -> {
                if (realValue == "1") {
                    val rawServices = binderLocalScope {
                        runCatching {
                            Settings.Secure.getString(
                                application.contentResolver,
                                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
                            )
                        }.getOrNull()
                    }
                    val res = SettingsFilterUtils.filterColonSeparatedComponents(rawServices) { pkg ->
                        service.shouldHide(caller, pkg)
                    }
                    if (res.changed && res.value.isEmpty()) true to "0" else false to null
                } else {
                    false to null
                }
            }
            Settings.Secure.ENABLED_INPUT_METHODS -> {
                val res = SettingsFilterUtils.filterColonSeparatedComponents(realValue) { pkg ->
                    service.shouldHide(caller, pkg)
                }
                if (res.changed) {
                    val out = res.value.ifEmpty {
                        service.getVisibleFallbackInputMethodId(caller).orEmpty()
                    }
                    true to out
                } else {
                    false to null
                }
            }
            Settings.Secure.DEFAULT_INPUT_METHOD -> {
                val pkg = SettingsFilterUtils.extractPackageFromEntry(realValue)
                if (pkg != null && service.shouldHide(caller, pkg)) {
                    val fallback = service.getVisibleFallbackInputMethodId(caller)
                    if (fallback != null) true to fallback else false to null
                } else {
                    false to null
                }
            }
            Constants.INPUT_METHODS_SUBTYPE_HISTORY -> {
                val res = SettingsFilterUtils.filterSubtypeHistory(
                    realValue,
                    null,
                ) { pkg -> service.shouldHide(caller, pkg) }
                if (res.changed) true to res.value else false to null
            }
            else -> false to null
        }
    }

    private fun resolveColumnValue(cursor: Cursor, col: String): Any? {
        val idx = cursor.getColumnIndex(col)
        if (idx < 0 || cursor.isNull(idx)) return null

        return when (cursor.getType(idx)) {
            Cursor.FIELD_TYPE_INTEGER -> cursor.getLong(idx)
            Cursor.FIELD_TYPE_STRING  -> cursor.getString(idx)
            Cursor.FIELD_TYPE_FLOAT   -> cursor.getDouble(idx)
            Cursor.FIELD_TYPE_BLOB    -> cursor.getBlob(idx)
            else -> null
        }
    }
}
