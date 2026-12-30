package org.frknkrc44.hma_oss.zygote.hook

import android.content.pm.ApplicationInfo
import android.os.Binder
import android.os.Process
import icu.nullptr.hidemyapplist.common.Constants
import org.frknkrc44.hma_oss.zygote.service.SystemServerHook
import org.frknkrc44.hma_oss.zygote.util.Logcat.logD
import org.frknkrc44.hma_oss.zygote.util.Logcat.logI
import org.frknkrc44.hma_oss.zygote.util.ZLUtils.getArgument
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.OPLUS_ACCESS_CONTROL_SERVICE_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.OPLUS_ACTIVITY_MANAGER_ENHANCE_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.OPLUS_SECURITY_PERMISSION_SERVICE_CLASS

class OplusHook : PmsHookTargetBase() {
    override val TAG = "OplusHook"

    private companion object {
        // OplusPermissionManager.INVALID_RES returned by queryPermissionAsUser for unknown packages
        const val OPLUS_PERMISSION_INVALID_RES = 3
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
        if (!hasAms && !hasPms && !hasAccessControl && !hasSecurityPermission) {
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
            }

            if (hasPms) {
                hookBeforePackage(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getAppIconBitmap", 1, null)
                hookBeforePackage(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "inOplusFreezePackageList", 2, false)
                hookBeforePackage(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getOplusFreezePackageState", 2, 0)
                hookBeforePackage(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getPackageFreezeState", 2, -1)
                hookBeforePackage(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getPackageFreezeUserSetting", 2, -1)
                hookBeforePackage(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "isSecurePayApp", 1, false)
                hookBeforePackage(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "isDetectApp", 1, false)

                hookAfterList(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getOplusFreezedPackageList", 1)
                hookAfterList(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getFreezedApplicationList", 1)
                hookAfterList(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getUserSettingFreezeableApplicationList", 1)
                hookAfterList(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getIconPackList", 0)
                hookAfterList(OPLUS_PACKAGE_MANAGER_ENHANCE_CLASS, "getDetectAppList", 0)
            }

            if (hasAccessControl) {
                hookBeforePackage(OPLUS_ACCESS_CONTROL_SERVICE_CLASS, "isEncryptPass", 2, false)
                // Explicit arg count 2 avoids hooking the internal 4-arg ActivityRecord overload.
                hookBeforePackage(OPLUS_ACCESS_CONTROL_SERVICE_CLASS, "isEncryptedPackage", 2, false)

                hookAfter(
                    arrayOf(OPLUS_ACCESS_CONTROL_SERVICE_CLASS),
                    arrayOf("getAccessControlAppsInfo"),
                    2,
                ) { methodName, _, hookData ->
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
                        logD(TAG) { "@$methodName: ${hidden.size} entries filtered for $callingUid ($caller)" }
                        val last = lastFilteredApp.getAndSet(caller)
                        if (last != caller) logI(TAG) { "@$methodName: query from $caller" }
                        hookData.result = filtered
                        hidden.forEach {
                            dataHolder.putShouldHideUidCache(callingUid, caller, it)
                        }
                        service.increasePMFilterCount(caller, hidden.size)
                    }
                }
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
                val pkg = when (entry) {
                    is String -> entry
                    is ApplicationInfo -> entry.packageName
                    else -> null
                }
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
