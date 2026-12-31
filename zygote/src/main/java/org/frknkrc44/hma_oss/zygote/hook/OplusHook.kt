package org.frknkrc44.hma_oss.zygote.hook

import android.content.pm.ApplicationInfo
import android.os.Binder
import android.os.Bundle
import android.os.Process
import icu.nullptr.hidemyapplist.common.Constants
import org.frknkrc44.hma_oss.zygote.service.SystemServerHook
import org.frknkrc44.hma_oss.zygote.util.Logcat.logD
import org.frknkrc44.hma_oss.zygote.util.Logcat.logI
import org.frknkrc44.hma_oss.zygote.util.ZLUtils.getArgument
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.OPLUS_ACCESS_CONTROL_SERVICE_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.OPLUS_ACTIVITY_MANAGER_ENHANCE_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.OPLUS_DISPLAY_MODE_SERVICE_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.OPLUS_SECURITY_PERMISSION_SERVICE_CLASS
import java.lang.reflect.Field
import java.util.concurrent.ConcurrentHashMap

class OplusHook : PmsHookTargetBase() {
    override val TAG = "OplusHook"

    private val packageNameFieldCache = ConcurrentHashMap<Class<*>, Any>()

    private companion object {
        // OplusPermissionManager.INVALID_RES returned by queryPermissionAsUser for unknown packages
        const val OPLUS_PERMISSION_INVALID_RES = 3
        val NO_FIELD = Any()
    }

    private fun hasClass(className: String): Boolean = runCatching {
        SystemServerHook.classLoader.loadClass(className)
        true
    }.getOrDefault(false)

    override fun load() {
        val hasAms = hasClass(OPLUS_ACTIVITY_MANAGER_ENHANCE_CLASS)
        val hasPms = hasClass(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS)
        val hasAccessControl = hasClass(OPLUS_ACCESS_CONTROL_SERVICE_CLASS)
        val hasSecurityPermission = hasClass(OPLUS_SECURITY_PERMISSION_SERVICE_CLASS)
        val hasDisplayMode = hasClass(OPLUS_DISPLAY_MODE_SERVICE_CLASS)
        if (!hasAms && !hasPms && !hasAccessControl && !hasSecurityPermission && !hasDisplayMode) {
            logD(TAG) { "OPlus framework classes not present, skipping" }
            return
        }

        hooker.apply {
            if (hasAms) {
                hookBeforePackage(OPLUS_ACTIVITY_MANAGER_ENHANCE_CLASS, "isPkgProcessRunning", 3, false)

                hookBefore(
                    arrayOf(OPLUS_ACTIVITY_MANAGER_ENHANCE_CLASS),
                    arrayOf("isUidProcessRunning"),
                    2,
                ) { methodName, frame, hookData ->
                    val callingUid = Binder.getCallingUid()
                    if (callingUid == Constants.UID_SYSTEM) return@hookBefore

                    val targetUid = frame.getArgument(1) as? Int ?: return@hookBefore
                    if (targetUid == callingUid || targetUid < Process.FIRST_APPLICATION_UID) {
                        return@hookBefore
                    }

                    val targetApps = getPackagesForUidLocal(targetUid)
                    if (targetApps.isEmpty()) return@hookBefore

                    val caller = getPackagesForUidLocal(callingUid).firstOrNull { pkg ->
                        service.isHookEnabled(pkg) && targetApps.all { target ->
                            service.shouldHide(pkg, target)
                        }
                    } ?: return@hookBefore

                    logD(TAG) { "@$methodName: filtered uid=$targetUid for $callingUid ($caller)" }
                    val last = lastFilteredApp.getAndSet(caller)
                    if (last != caller) logI(TAG) { "@$methodName: query from $caller" }
                    hookData.result = false
                    targetApps.forEach { target ->
                        dataHolder.putShouldHideUidCache(callingUid, caller, target)
                    }
                    service.increasePMFilterCount(caller)
                }

                hookBeforePackage(OPLUS_ACTIVITY_MANAGER_ENHANCE_CLASS, "getDexPreloadParams", 2, null)
                hookAfterList(OPLUS_ACTIVITY_MANAGER_ENHANCE_CLASS, "getGlobalPkgWhiteList", 1)
            }

            if (hasPms) {
                hookBeforePackage(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getAppIconBitmap", 1, null)
                hookBeforePackage(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "inOplusFreezePackageList", 2, false)
                hookBeforePackage(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getOplusFreezePackageState", 2, 0)
                hookBeforePackage(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getPackageFreezeState", 2, -1)
                hookBeforePackage(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getPackageFreezeUserSetting", 2, -1)
                hookBeforePackage(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "isSecurePayApp", 1, false)
                hookBeforePackage(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "isDetectApp", 1, false)
                hookBeforePackage(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getAbiCheckResult", 1, -1)
                hookBeforePackage(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getRemovableAppInfo", 1, null)
                hookBeforePackage(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "isSystemDataApp", 1, false)
                hookBeforePackage(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getArchivedAppIconWithoutOverlay", 2, null)

                hookAfterList(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getOplusFreezedPackageList", 1)
                hookAfterList(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getFreezedApplicationList", 1)
                hookAfterList(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getUserSettingFreezeableApplicationList", 1)
                hookAfterList(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getIconPackList", 0)
                hookAfterList(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getDetectAppList", 0)
                hookAfterList(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getRemovableAppList", 0)
                hookAfterList(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getValidAppList", 0)
                hookAfterList(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getRemovableAppInfos", 0)
                hookAfterList(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getRemovedAppInfos", 0)
                hookAfterList(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getAppListFromPartition", 1)
                hookAfterList(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getInvalidAppChannel", 0)
                hookAfterList(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "queryIncompatibleApplist", 0)

                hookAfterMap(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getAppIconsCache", 1)
            }

            if (hasAccessControl) {
                hookBeforePackage(OPLUS_ACCESS_CONTROL_SERVICE_CLASS, "isEncryptPass", 2, false)
                // Explicit arg count 2 avoids hooking the internal 4-arg ActivityRecord overload.
                hookBeforePackage(OPLUS_ACCESS_CONTROL_SERVICE_CLASS, "isEncryptedPackage", 2, false)
                hookAfterMap(OPLUS_ACCESS_CONTROL_SERVICE_CLASS, "getAccessControlAppsInfo", 2)
            }

            if (hasSecurityPermission) {
                hookBeforePackage(OPLUS_SECURITY_PERMISSION_SERVICE_CLASS, "queryPackagePermissionsAsUser", 2, null)
                hookBeforePackage(
                    OPLUS_SECURITY_PERMISSION_SERVICE_CLASS,
                    "queryPermissionAsUser",
                    3,
                    OPLUS_PERMISSION_INVALID_RES,
                )
                hookBeforePackage(OPLUS_SECURITY_PERMISSION_SERVICE_CLASS, "readRecommendPermissions", 1, null)
                hookBeforePackage(OPLUS_SECURITY_PERMISSION_SERVICE_CLASS, "readRecommendPermissionsAsUser", 2, null)
                hookBeforePackageLambda(
                    OPLUS_SECURITY_PERMISSION_SERVICE_CLASS,
                    "getBackgroundLocationUsage",
                    2,
                ) { HashMap<Any?, Any?>() }
                hookBeforePackageLambda(
                    OPLUS_SECURITY_PERMISSION_SERVICE_CLASS,
                    "getPermissionFlagsForPackageAsUser",
                    3,
                ) { HashMap<Any?, Any?>() }
            }

            if (hasDisplayMode) {
                hookBeforePackage(OPLUS_DISPLAY_MODE_SERVICE_CLASS, "isDisplayCompat", 2, false)

                hooker.hookAfter(
                    arrayOf(OPLUS_DISPLAY_MODE_SERVICE_CLASS),
                    arrayOf("getAppOverrideRefreshRateList"),
                    0,
                ) { methodName, _, hookData ->
                    val callingUid = Binder.getCallingUid()
                    if (callingUid == Constants.UID_SYSTEM || callingUid < Process.FIRST_APPLICATION_UID) {
                        return@hookAfter
                    }

                    val result = hookData.result as? Bundle ?: return@hookAfter
                    val keys = result.keySet()
                    if (keys.isEmpty()) return@hookAfter

                    val caller = dataHolder.findCallerByUid(callingUid)
                        ?: getPackagesForUidLocal(callingUid).firstOrNull {
                            service.isHookEnabled(it)
                        } ?: return@hookAfter

                    val hidden = HashSet<String>()
                    var removedCount = 0
                    var filteredBundle: Bundle? = null
                    for (key in keys) {
                        val list = runCatching { result.getStringArrayList(key) }.getOrNull() ?: continue
                        if (list.isEmpty()) continue
                        val kept = ArrayList<String>(list.size)
                        var listChanged = false
                        for (entry in list) {
                            val pkg = entry?.substringBefore(',')?.trim()
                            if (!pkg.isNullOrEmpty() && service.shouldHide(caller, pkg)) {
                                hidden.add(pkg)
                                removedCount++
                                listChanged = true
                            } else if (entry != null) {
                                kept.add(entry)
                            }
                        }
                        if (listChanged) {
                            if (filteredBundle == null) filteredBundle = Bundle(result)
                            filteredBundle.putStringArrayList(key, kept)
                        }
                    }

                    if (filteredBundle != null && removedCount > 0) {
                        logD(TAG) { "@$methodName: $removedCount entries filtered for $callingUid ($caller)" }
                        val last = lastFilteredApp.getAndSet(caller)
                        if (last != caller) logI(TAG) { "@$methodName: query from $caller" }
                        hookData.result = filteredBundle
                        hidden.forEach {
                            dataHolder.putShouldHideUidCache(callingUid, caller, it)
                        }
                        service.increasePMFilterCount(caller, removedCount)
                    }
                }
            }
        }
    }

    private fun hookBeforePackage(
        className: String,
        methodName: String,
        argCount: Int,
        valueForHiding: Any?,
    ) {
        hooker.hookBefore(
            arrayOf(className),
            arrayOf(methodName),
            argCount,
        ) { name, frame, hookData ->
            applyPackageHiding(
                name,
                hookData,
                { Binder.getCallingUid() },
                { frame.getArgument(1) as? String },
                { getPackagesForUidLocal(it) },
                valueForHiding,
            )
        }
    }

    private fun hookBeforePackageLambda(
        className: String,
        methodName: String,
        argCount: Int,
        valueFactory: () -> Any?,
    ) {
        hooker.hookBefore(
            arrayOf(className),
            arrayOf(methodName),
            argCount,
        ) { name, frame, hookData ->
            applyPackageHidingLambda(
                name,
                hookData,
                { Binder.getCallingUid() },
                { frame.getArgument(1) as? String },
                { getPackagesForUidLocal(it) },
                valueFactory,
            )
        }
    }

    private fun extractPackageName(entry: Any?): String? = when (entry) {
        null -> null
        is String -> entry
        is ApplicationInfo -> entry.packageName
        else -> {
            val cached = packageNameFieldCache.computeIfAbsent(entry.javaClass) { cls ->
                runCatching {
                    cls.getDeclaredField("packageName").apply { isAccessible = true }
                }.getOrNull() ?: NO_FIELD
            }
            if (cached is Field) {
                runCatching { cached.get(entry) as? String }.getOrNull()
            } else {
                null
            }
        }
    }

    private fun hookAfterMap(
        className: String,
        methodName: String,
        argCount: Int,
    ) {
        hooker.hookAfter(
            arrayOf(className),
            arrayOf(methodName),
            argCount,
        ) { name, _, hookData ->
            val callingUid = Binder.getCallingUid()
            if (callingUid == Constants.UID_SYSTEM) return@hookAfter

            val result = hookData.result as? Map<*, *> ?: return@hookAfter
            if (result.isEmpty()) return@hookAfter

            val caller = dataHolder.findCallerByUid(callingUid)
                ?: getPackagesForUidLocal(callingUid).firstOrNull {
                    service.isHookEnabled(it)
                } ?: return@hookAfter

            val hidden = HashSet<String>()
            val filtered = LinkedHashMap<Any?, Any?>(result.size)
            for ((key, value) in result) {
                if (key is String && service.shouldHide(caller, key)) {
                    hidden.add(key)
                } else {
                    filtered[key] = value
                }
            }

            if (hidden.isNotEmpty()) {
                logD(TAG) { "@$name: ${hidden.size} entries filtered for $callingUid ($caller)" }
                val last = lastFilteredApp.getAndSet(caller)
                if (last != caller) logI(TAG) { "@$name: query from $caller" }
                hookData.result = filtered
                hidden.forEach {
                    dataHolder.putShouldHideUidCache(callingUid, caller, it)
                }
                service.increasePMFilterCount(caller, hidden.size)
            }
        }
    }

    private fun hookAfterList(
        className: String,
        methodName: String,
        argCount: Int,
    ) {
        hooker.hookAfter(
            arrayOf(className),
            arrayOf(methodName),
            argCount,
        ) { name, _, hookData ->
            val callingUid = Binder.getCallingUid()
            if (callingUid == Constants.UID_SYSTEM) return@hookAfter

            val result = hookData.result as? List<*> ?: return@hookAfter
            if (result.isEmpty()) return@hookAfter

            val caller = dataHolder.findCallerByUid(callingUid)
                ?: getPackagesForUidLocal(callingUid).firstOrNull {
                    service.isHookEnabled(it)
                } ?: return@hookAfter

            val hidden = HashSet<String>()
            val filtered = result.filterNot { entry ->
                val pkg = extractPackageName(entry)
                if (pkg != null && service.shouldHide(caller, pkg)) {
                    hidden.add(pkg)
                    true
                } else {
                    false
                }
            }

            if (filtered.size != result.size) {
                val amount = result.size - filtered.size
                logD(TAG) { "@$name: $amount entries filtered for $callingUid ($caller)" }
                val last = lastFilteredApp.getAndSet(caller)
                if (last != caller) logI(TAG) { "@$name: query from $caller" }
                hookData.result = filtered
                hidden.forEach {
                    dataHolder.putShouldHideUidCache(callingUid, caller, it)
                }
                service.increasePMFilterCount(caller, amount)
            }
        }
    }
}
