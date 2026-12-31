package org.frknkrc44.hma_oss.zygote.hook

import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.Binder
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
        const val SHARED_DATA_CALLING_UID = "callingUid"
        const val SHARED_DATA_DATABASE = "database"
        const val SHARED_DATA_ORIG_PROJ = "origProj"
        const val SHARED_DATA_METHOD = "method"

        val validCallMethods = arrayOf("GET", "LIST")
        val validDBs = arrayOf(
            Constants.SETTINGS_GLOBAL,
            Constants.SETTINGS_SECURE,
            Constants.SETTINGS_SYSTEM,
        )

        val defaultSecureColonKeys = setOf(
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
            Constants.ENABLED_NOTIFICATION_LISTENERS,
            Constants.ENABLED_NOTIFICATION_ASSISTANT,
            "notified_non_accessibility_category_services",
            "accessibility_turn_off_skip_package",
            "accessibility_qs_targets",
            "accessibility_shortcut_target_service",
        )

        val defaultSecureQsTileKeys = setOf(
            "sysui_qs_tiles",
            "oplus_sysui_qs_tiles",
            "qs_auto_tiles",
        )

        val defaultSecureMediaButtonKeys = setOf(
            "media_button_receiver",
            "vivo_media_button_receiver",
        )

        val defaultSecureCommaKeys = setOf(
            "blocked_remind_pkg_name_record",
            "debug_package",
            "frozen_dlg",
            "pregrant_packages",
            "no_frozen",
            "screen_share_protect_sensitive_app",
            "gservices_restricted_app",
            "top_notification",
            "miui_home_hide_app_list",
            "com.xiaomi.market_need_update_app_packages_list",
            "miui_recents_privacy_thumbnail_blur",
            "taplus_blacklist",
            "xiaoai_recognize_appblacklist",
            "allow_notification_applist_v3",
            "key_ongoing_app_list",
            "edge_lighting_recommend_app_list",
            "vivo_rms_active_request_reason",
        )

        val defaultSecureSemicolonKeys = setOf(
            "mcs_not_intercept_pkg",
            "gallery_pin_list",
        )

        val defaultSecureSinglePkgKeys = setOf(
            "xiaomi_mi_play_last_playing_package_name",
        )

        val defaultGlobalCommaKeys = setOf(
            "systemui_icon_badge_packages",
            "safe_readapps_list",
            "oplus_games_low_latency_state",
            "otch_auto_favorite_packages",
            "translate_during_allow_apps",
        )

        val defaultSystemSemicolonKeys = setOf(
            "oplus_font_kill_protect_list",
        )

        val defaultSystemCommaKeys = setOf(
            "locked_apps",
            "manual_modified_app_list",
            "upslide_quick_launch_apps",
            "super_power_save_desktop_app_list",
        )

        val defaultSystemSinglePkgKeys = setOf(
            "last_app_dark_mode_pkg",
            "current_background_game_package",
        )

        val defaultSanitizedKeysByDb = mapOf(
            Constants.SETTINGS_SECURE to (
                defaultSecureColonKeys +
                    setOf(
                        Settings.Secure.ACCESSIBILITY_ENABLED,
                        Settings.Secure.TOUCH_EXPLORATION_ENABLED,
                        Settings.Secure.ENABLED_INPUT_METHODS,
                        Settings.Secure.DEFAULT_INPUT_METHOD,
                        Constants.INPUT_METHODS_SUBTYPE_HISTORY,
                    ) +
                    defaultSecureQsTileKeys +
                    defaultSecureMediaButtonKeys +
                    defaultSecureCommaKeys +
                    defaultSecureSemicolonKeys +
                    defaultSecureSinglePkgKeys
                ),
            Constants.SETTINGS_GLOBAL to defaultGlobalCommaKeys,
            Constants.SETTINGS_SYSTEM to (
                defaultSystemSemicolonKeys +
                    defaultSystemCommaKeys +
                    defaultSystemSinglePkgKeys
                ),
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
                        database !in defaultSanitizedKeysByDb) {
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
                    hookData.sharedData[SHARED_DATA_CALLING_UID] = Binder.getCallingUid()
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
                    val callingUid = hookData.sharedData[SHARED_DATA_CALLING_UID] as Int
                    val database = hookData.sharedData[SHARED_DATA_DATABASE] as String
                    val hiddenSet = dataHolder.getFastUidPolicy(callingUid)?.hiddenPackages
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
                            val (replaced, spoofed) = resolveSetting(caller, database, name, realVal, hiddenSet)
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

                    if (database !in validDBs) {
                        return@hookBefore hookData.doSkipAfter()
                    }

                    hookData.sharedData[SHARED_DATA_CALLER] = caller
                    hookData.sharedData[SHARED_DATA_CALLING_UID] = Binder.getCallingUid()
                    hookData.sharedData[SHARED_DATA_METHOD] = method
                    hookData.sharedData[SHARED_DATA_DATABASE] = database
                    hookData.sharedData[KEY_NAME] = name
                },
                hookAfter = hookAfter@{ _, _, hookData ->
                    val caller = hookData.sharedData[SHARED_DATA_CALLER] as String
                    val callingUid = hookData.sharedData[SHARED_DATA_CALLING_UID] as Int
                    val hiddenSet = dataHolder.getFastUidPolicy(callingUid)?.hiddenPackages
                    val method = hookData.sharedData[SHARED_DATA_METHOD] as String
                    val database = hookData.sharedData[SHARED_DATA_DATABASE] as String
                    val name = hookData.sharedData[KEY_NAME] as? String

                    logD(TAG) { "@spoofSettings CALL received caller: $caller, method: $method, name: $name" }

                    when (method) {
                        "GET_global", "GET_secure", "GET_system" -> {
                            val returnVal = hookData.result as? Bundle
                            val realValue = returnVal?.getString(Settings.NameValueTable.VALUE)
                            if (name != null && realValue != null) {
                                val (replaced, spoofed) = resolveSetting(caller, database, name, realValue, hiddenSet)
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
                                val (replaced, spoofed) = resolveSetting(caller, database, key, realVal, hiddenSet)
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
        hiddenPackages: Set<String>?,
    ): Pair<Boolean, String?> {
        val dbName = getOverriddenDatabaseName(database, name)
        val repl = service.getSpoofedSetting(caller, name, dbName)
        if (repl != null) {
            return true to repl.value
        }

        // Default hidden-package sanitization for Settings values so Settings stay
        // consistent with framework hooks even when user settings presets are disabled.
        if (!service.isHookEnabled(caller)) {
            return false to null
        }

        val hidePred: (String) -> Boolean = { pkg -> service.shouldHide(caller, pkg) }
        return when (dbName) {
            Constants.SETTINGS_SECURE -> when (name) {
                in defaultSecureColonKeys -> {
                    val res = SettingsFilterUtils.filterColonSeparatedComponents(realValue, hidePred)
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
                        val res = SettingsFilterUtils.filterColonSeparatedComponents(rawServices, hidePred)
                        if (res.changed && res.value.isEmpty()) true to "0" else false to null
                    } else {
                        false to null
                    }
                }
                Settings.Secure.ENABLED_INPUT_METHODS -> {
                    val res = SettingsFilterUtils.filterColonSeparatedComponents(realValue, hidePred)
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
                    val res = SettingsFilterUtils.filterSubtypeHistory(realValue, null, hidePred)
                    if (res.changed) true to res.value else false to null
                }
                in defaultSecureQsTileKeys -> {
                    val res = SettingsFilterUtils.filterQsTiles(realValue, hidePred)
                    if (res.changed) true to res.value else false to null
                }
                in defaultSecureMediaButtonKeys -> {
                    val res = SettingsFilterUtils.filterMediaButtonReceiver(realValue, hidePred)
                    if (res.changed) true to res.value else false to null
                }
                in defaultSecureCommaKeys -> {
                    val res = SettingsFilterUtils.filterDelimitedPackages(realValue, ',', hidePred)
                    if (res.changed) true to res.value else false to null
                }
                in defaultSecureSemicolonKeys -> {
                    val res = SettingsFilterUtils.filterDelimitedPackages(realValue, ';', hidePred)
                    if (res.changed) true to res.value else false to null
                }
                in defaultSecureSinglePkgKeys -> {
                    val res = SettingsFilterUtils.filterSinglePackage(realValue, hidePred)
                    if (res.changed) true to res.value else false to null
                }
                else -> resolveGenericSetting(name, realValue, hiddenPackages)
            }
            Constants.SETTINGS_GLOBAL -> when (name) {
                in defaultGlobalCommaKeys -> {
                    val res = SettingsFilterUtils.filterDelimitedPackages(realValue, ',', hidePred)
                    if (res.changed) true to res.value else false to null
                }
                else -> resolveGenericSetting(name, realValue, hiddenPackages)
            }
            Constants.SETTINGS_SYSTEM -> when (name) {
                in defaultSystemSemicolonKeys -> {
                    val res = SettingsFilterUtils.filterDelimitedPackages(realValue, ';', hidePred)
                    if (res.changed) true to res.value else false to null
                }
                in defaultSystemCommaKeys -> {
                    val res = SettingsFilterUtils.filterDelimitedPackages(realValue, ',', hidePred)
                    if (res.changed) true to res.value else false to null
                }
                in defaultSystemSinglePkgKeys -> {
                    val res = SettingsFilterUtils.filterSinglePackage(realValue, hidePred)
                    if (res.changed) true to res.value else false to null
                }
                else -> resolveGenericSetting(name, realValue, hiddenPackages)
            }
            else -> resolveGenericSetting(name, realValue, hiddenPackages)
        }
    }

    private fun resolveGenericSetting(
        name: String,
        realValue: String?,
        hiddenPackages: Set<String>?,
    ): Pair<Boolean, String?> {
        if (hiddenPackages.isNullOrEmpty()) return false to null
        if (SettingsFilterUtils.keyMatchesHiddenPackage(name, hiddenPackages)) {
            return true to null
        }
        val res = SettingsFilterUtils.sanitizeGenericValue(realValue, hiddenPackages)
        return if (res.changed) true to res.value else false to null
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
