package org.frknkrc44.hma_oss.zygote.hook

import android.content.ComponentName
import android.graphics.drawable.Icon
import android.os.Binder
import android.os.Bundle
import android.os.Process
import android.view.KeyboardShortcutGroup
import android.view.KeyboardShortcutInfo
import com.v7878.unsafe.Reflection.getDeclaredMethod
import icu.nullptr.hidemyapplist.common.Constants
import org.frknkrc44.hma_oss.zygote.service.FastUidHideIndex
import org.frknkrc44.hma_oss.zygote.util.Logcat.logD
import org.frknkrc44.hma_oss.zygote.util.Logcat.logI
import org.frknkrc44.hma_oss.zygote.util.ZLUtils.getArgument
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.ACTIVITY_TASK_MANAGER_SERVICE_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.BINARY_TRANSPARENCY_SERVICE_IMPL_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.DOMAIN_VERIFICATION_SERVICE_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.MEDIA_METRICS_BINDER_SERVICE_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.OVERLAY_MANAGER_BINDER_SERVICE_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.ROLE_SERVICE_STUB_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.WINDOW_MANAGER_SERVICE_CLASS
import java.lang.reflect.Field
import java.lang.reflect.Method
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference

class SystemVisibilityHook : IFrameworkHook {
    override val TAG = "SystemVisibilityHook"

    private val lastFilteredApp = AtomicReference<String?>(null)
    private val memberCache = ConcurrentHashMap<String, Any>()

    private companion object {
        const val PER_USER_RANGE = 100000
        val NO_MEMBER = Any()

        val roleSingleMethods = arrayOf(
            "getBrowserRoleHolder",
            "getSmsRoleHolder",
            "getEmergencyRoleHolder",
        )

        val binaryTransparencyMethods = arrayOf(
            "collectAllUpdatedPreloadInfo",
            "collectAllSilentInstalledMbaInfo",
        )
    }

    private fun extractStringMember(obj: Any?, methodName: String, fieldName: String): String? {
        if (obj == null) return null
        val cls = obj.javaClass
        val cacheKey = "${cls.name}#$methodName#$fieldName"
        val member = memberCache.computeIfAbsent(cacheKey) {
            runCatching {
                cls.getMethod(methodName).apply { isAccessible = true }
            }.getOrNull()
                ?: runCatching {
                    cls.getDeclaredField(fieldName).apply { isAccessible = true }
                }.getOrNull()
                ?: NO_MEMBER
        }
        return when (member) {
            is Method -> runCatching { member.invoke(obj) as? String }.getOrNull()
            is Field -> runCatching { member.get(obj) as? String }.getOrNull()
            else -> null
        }
    }

    private fun extractOverlayPackages(info: Any?): Pair<String?, String?> =
        extractStringMember(info, "getPackageName", "packageName") to
            extractStringMember(info, "getTargetPackageName", "targetPackageName")

    private fun extractOverlayIdentifierPackage(id: Any?): String? =
        extractStringMember(id, "getPackageName", "mPackageName")

    private val shortcutGetIconMethod by lazy {
        runCatching {
            KeyboardShortcutInfo::class.java.getDeclaredMethod("getIcon").apply {
                isAccessible = true
            }
        }.getOrNull()
    }

    private val iconGetResPackageMethod by lazy {
        runCatching {
            Icon::class.java.getDeclaredMethod("getResPackage").apply {
                isAccessible = true
            }
        }.getOrNull()
    }

    private val groupIsSystemMethod by lazy {
        runCatching {
            getDeclaredMethod(
                KeyboardShortcutGroup::class.java,
                "isSystemGroup",
            ).apply { isAccessible = true }
        }.getOrNull()
    }

    private val groupSystemCtor by lazy {
        runCatching {
            KeyboardShortcutGroup::class.java.getDeclaredConstructor(
                CharSequence::class.java,
                List::class.java,
                Boolean::class.javaPrimitiveType,
            ).apply { isAccessible = true }
        }.getOrNull()
    }

    override fun load() {
        hooker.apply {
            hookBefore(
                arrayOf(MEDIA_METRICS_BINDER_SERVICE_CLASS),
                arrayOf("checkPermission"),
                3,
            ) { methodName, frame, hookData ->
                val callingUid = Binder.getCallingUid()
                if (callingUid == Constants.UID_SYSTEM || callingUid < Process.FIRST_APPLICATION_UID) {
                    return@hookBefore
                }

                val targetUid = frame.getArgument(3) as? Int ?: return@hookBefore
                if (targetUid == callingUid || targetUid < Process.FIRST_APPLICATION_UID) {
                    return@hookBefore
                }

                val fastPolicy = dataHolder.fastUidIndex?.forCaller(callingUid)
                if (fastPolicy != null) {
                    val targetAppId = targetUid % PER_USER_RANGE
                    if (targetAppId in FastUidHideIndex.FIRST_APP_ID..FastUidHideIndex.LAST_APP_ID &&
                        fastPolicy.stateForAppId(targetAppId) == FastUidHideIndex.STATE_HIDDEN.toInt()
                    ) {
                        hookData.result = false
                        fastPolicy.recordPmHit(1)
                        logD(TAG) { "@$methodName: filtered uid=$targetUid (fast) for $callingUid" }
                    }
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

            hookAfter(
                arrayOf(WINDOW_MANAGER_SERVICE_CLASS),
                arrayOf("getApplicationLaunchKeyboardShortcuts"),
                1,
            ) { methodName, _, hookData ->
                val callingUid = Binder.getCallingUid()
                if (callingUid == Constants.UID_SYSTEM || callingUid < Process.FIRST_APPLICATION_UID) {
                    return@hookAfter
                }

                val group = hookData.result as? KeyboardShortcutGroup ?: return@hookAfter
                val items = group.items ?: return@hookAfter
                if (items.isEmpty()) return@hookAfter

                val caller = dataHolder.findCallerByUid(callingUid)
                    ?: getPackagesForUidLocal(callingUid).firstOrNull { service.isHookEnabled(it) }
                    ?: return@hookAfter

                val getIcon = shortcutGetIconMethod ?: return@hookAfter
                val getResPackage = iconGetResPackageMethod ?: return@hookAfter

                val hidden = HashSet<String>()
                val filtered = ArrayList<KeyboardShortcutInfo>(items.size)
                for (item in items) {
                    val icon = runCatching { getIcon.invoke(item) as? Icon }.getOrNull()
                    val resPkg = if (icon != null) {
                        runCatching { getResPackage.invoke(icon) as? String }.getOrNull()
                    } else {
                        null
                    }
                    if (resPkg != null && service.shouldHide(caller, resPkg)) {
                        hidden.add(resPkg)
                    } else {
                        filtered.add(item)
                    }
                }

                if (hidden.isNotEmpty()) {
                    val isSystemGroup = runCatching {
                        groupIsSystemMethod?.invoke(group) as? Boolean
                    }.getOrNull() ?: false
                    val rebuilt = runCatching {
                        groupSystemCtor?.newInstance(group.label, filtered, isSystemGroup)
                    }.getOrNull() ?: KeyboardShortcutGroup(group.label, filtered)
                    logD(TAG) { "@$methodName: ${hidden.size} entries filtered for $callingUid ($caller)" }
                    val last = lastFilteredApp.getAndSet(caller)
                    if (last != caller) logI(TAG) { "@$methodName: query from $caller" }
                    hookData.result = rebuilt
                    hidden.forEach {
                        dataHolder.putShouldHideUidCache(callingUid, caller, it)
                    }
                    service.increasePMFilterCount(caller, hidden.size)
                }
            }

            for (method in roleSingleMethods) {
                hookAfter(
                    arrayOf(ROLE_SERVICE_STUB_CLASS),
                    arrayOf(method),
                    1,
                ) { methodName, _, hookData ->
                    val callingUid = Binder.getCallingUid()
                    if (callingUid == Constants.UID_SYSTEM || callingUid < Process.FIRST_APPLICATION_UID) {
                        return@hookAfter
                    }

                    val holderPkg = hookData.result as? String ?: return@hookAfter
                    if (dataHolder.shouldHideFromUid(callingUid, holderPkg) == true) {
                        hookData.result = null
                        service.increasePMFilterCount(callingUid)
                        logD(TAG) { "@$methodName caller cache: $callingUid, target: $holderPkg" }
                        return@hookAfter
                    }

                    val caller = getPackagesForUidLocal(callingUid).firstOrNull {
                        service.shouldHide(it, holderPkg)
                    } ?: return@hookAfter

                    logD(TAG) { "@$methodName: masked $holderPkg for $callingUid ($caller)" }
                    val last = lastFilteredApp.getAndSet(caller)
                    if (last != caller) logI(TAG) { "@$methodName: query from $caller" }
                    hookData.result = null
                    dataHolder.putShouldHideUidCache(callingUid, caller, holderPkg)
                    service.increasePMFilterCount(caller)
                }
            }

            hookAfter(
                arrayOf(ROLE_SERVICE_STUB_CLASS),
                arrayOf("getRoleHoldersAsUser"),
                2,
            ) { methodName, _, hookData ->
                val callingUid = Binder.getCallingUid()
                if (callingUid == Constants.UID_SYSTEM || callingUid < Process.FIRST_APPLICATION_UID) {
                    return@hookAfter
                }

                val result = hookData.result as? List<*> ?: return@hookAfter
                if (result.isEmpty()) return@hookAfter

                val caller = dataHolder.findCallerByUid(callingUid)
                    ?: getPackagesForUidLocal(callingUid).firstOrNull { service.isHookEnabled(it) }
                    ?: return@hookAfter

                val hidden = HashSet<String>()
                val filtered = ArrayList<Any?>(result.size)
                for (entry in result) {
                    if (entry is String && service.shouldHide(caller, entry)) {
                        hidden.add(entry)
                    } else {
                        filtered.add(entry)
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

            hookBefore(
                arrayOf(ACTIVITY_TASK_MANAGER_SERVICE_CLASS),
                arrayOf("supportsSplitScreen"),
                1,
            ) { methodName, frame, hookData ->
                val callingUid = Binder.getCallingUid()
                if (callingUid == Constants.UID_SYSTEM || callingUid < Process.FIRST_APPLICATION_UID) {
                    return@hookBefore
                }

                val component = frame.getArgument(1) as? ComponentName ?: return@hookBefore
                val targetPkg = component.packageName
                if (dataHolder.shouldHideFromUid(callingUid, targetPkg) == true) {
                    hookData.result = false
                    service.increasePMFilterCount(callingUid)
                    logD(TAG) { "@$methodName caller cache: $callingUid, target: $targetPkg" }
                    return@hookBefore
                }

                val caller = getPackagesForUidLocal(callingUid).firstOrNull {
                    service.shouldHide(it, targetPkg)
                } ?: return@hookBefore

                logD(TAG) { "@$methodName: filtered $targetPkg for $callingUid ($caller)" }
                val last = lastFilteredApp.getAndSet(caller)
                if (last != caller) logI(TAG) { "@$methodName: query from $caller" }
                hookData.result = false
                dataHolder.putShouldHideUidCache(callingUid, caller, targetPkg)
                service.increasePMFilterCount(caller)
            }

            // OverlayManagerService$1
            hookBefore(
                arrayOf(OVERLAY_MANAGER_BINDER_SERVICE_CLASS),
                arrayOf("getOverlayInfo"),
                2,
            ) { methodName, frame, hookData ->
                val callingUid = Binder.getCallingUid()
                if (callingUid == Constants.UID_SYSTEM || callingUid < Process.FIRST_APPLICATION_UID) {
                    return@hookBefore
                }

                val targetPkg = frame.getArgument(1) as? String ?: return@hookBefore
                if (dataHolder.shouldHideFromUid(callingUid, targetPkg) == true) {
                    hookData.result = null
                    service.increasePMFilterCount(callingUid)
                    logD(TAG) { "@$methodName caller cache: $callingUid, target: $targetPkg" }
                    return@hookBefore
                }

                val caller = getPackagesForUidLocal(callingUid).firstOrNull {
                    service.shouldHide(it, targetPkg)
                } ?: return@hookBefore

                logD(TAG) { "@$methodName: filtered $targetPkg for $callingUid ($caller)" }
                val last = lastFilteredApp.getAndSet(caller)
                if (last != caller) logI(TAG) { "@$methodName: query from $caller" }
                hookData.result = null
                dataHolder.putShouldHideUidCache(callingUid, caller, targetPkg)
                service.increasePMFilterCount(caller)
            }

            hookBefore(
                arrayOf(OVERLAY_MANAGER_BINDER_SERVICE_CLASS),
                arrayOf("getOverlayInfoByIdentifier"),
                2,
            ) { methodName, frame, hookData ->
                val callingUid = Binder.getCallingUid()
                if (callingUid == Constants.UID_SYSTEM || callingUid < Process.FIRST_APPLICATION_UID) {
                    return@hookBefore
                }

                val targetPkg = extractOverlayIdentifierPackage(frame.getArgument(1)) ?: return@hookBefore
                if (dataHolder.shouldHideFromUid(callingUid, targetPkg) == true) {
                    hookData.result = null
                    service.increasePMFilterCount(callingUid)
                    logD(TAG) { "@$methodName caller cache: $callingUid, target: $targetPkg" }
                    return@hookBefore
                }

                val caller = getPackagesForUidLocal(callingUid).firstOrNull {
                    service.shouldHide(it, targetPkg)
                } ?: return@hookBefore

                logD(TAG) { "@$methodName: filtered $targetPkg for $callingUid ($caller)" }
                val last = lastFilteredApp.getAndSet(caller)
                if (last != caller) logI(TAG) { "@$methodName: query from $caller" }
                hookData.result = null
                dataHolder.putShouldHideUidCache(callingUid, caller, targetPkg)
                service.increasePMFilterCount(caller)
            }

            hookAfter(
                arrayOf(OVERLAY_MANAGER_BINDER_SERVICE_CLASS),
                arrayOf("getOverlayInfosForTarget"),
                2,
            ) { methodName, frame, hookData ->
                val callingUid = Binder.getCallingUid()
                if (callingUid == Constants.UID_SYSTEM || callingUid < Process.FIRST_APPLICATION_UID) {
                    return@hookAfter
                }

                val targetArg = frame.getArgument(1) as? String
                val result = hookData.result as? List<*>
                if (result.isNullOrEmpty() && targetArg == null) return@hookAfter

                if (targetArg != null) {
                    if (dataHolder.shouldHideFromUid(callingUid, targetArg) == true) {
                        hookData.result = emptyList<Any>()
                        service.increasePMFilterCount(callingUid)
                        logD(TAG) { "@$methodName caller cache: $callingUid, target: $targetArg" }
                        return@hookAfter
                    }
                    val hideTargetCaller = getPackagesForUidLocal(callingUid).firstOrNull {
                        service.shouldHide(it, targetArg)
                    }
                    if (hideTargetCaller != null) {
                        logD(TAG) { "@$methodName: masked target $targetArg for $callingUid ($hideTargetCaller)" }
                        val last = lastFilteredApp.getAndSet(hideTargetCaller)
                        if (last != hideTargetCaller) logI(TAG) { "@$methodName: query from $hideTargetCaller" }
                        hookData.result = emptyList<Any>()
                        dataHolder.putShouldHideUidCache(callingUid, hideTargetCaller, targetArg)
                        service.increasePMFilterCount(hideTargetCaller)
                        return@hookAfter
                    }
                }

                if (result.isNullOrEmpty()) return@hookAfter
                val caller = dataHolder.findCallerByUid(callingUid)
                    ?: getPackagesForUidLocal(callingUid).firstOrNull { service.isHookEnabled(it) }
                    ?: return@hookAfter

                val hidden = HashSet<String>()
                val filtered = ArrayList<Any?>(result.size)
                for (entry in result) {
                    val (overlayPkg, overlayTargetPkg) = extractOverlayPackages(entry)
                    val matchedPkg = when {
                        overlayPkg != null && service.shouldHide(caller, overlayPkg) -> overlayPkg
                        overlayTargetPkg != null && service.shouldHide(caller, overlayTargetPkg) -> overlayTargetPkg
                        else -> null
                    }
                    if (matchedPkg != null) {
                        hidden.add(matchedPkg)
                    } else {
                        filtered.add(entry)
                    }
                }

                if (filtered.size != result.size) {
                    val amount = result.size - filtered.size
                    logD(TAG) { "@$methodName: $amount entries filtered for $callingUid ($caller)" }
                    val last = lastFilteredApp.getAndSet(caller)
                    if (last != caller) logI(TAG) { "@$methodName: query from $caller" }
                    hookData.result = if (filtered.isEmpty()) emptyList<Any>() else filtered
                    hidden.forEach {
                        dataHolder.putShouldHideUidCache(callingUid, caller, it)
                    }
                    service.increasePMFilterCount(caller, amount)
                }
            }

            hookAfter(
                arrayOf(OVERLAY_MANAGER_BINDER_SERVICE_CLASS),
                arrayOf("getAllOverlays"),
                1,
            ) { methodName, _, hookData ->
                val callingUid = Binder.getCallingUid()
                if (callingUid == Constants.UID_SYSTEM || callingUid < Process.FIRST_APPLICATION_UID) {
                    return@hookAfter
                }

                val result = hookData.result as? Map<*, *> ?: return@hookAfter
                if (result.isEmpty()) return@hookAfter

                val caller = dataHolder.findCallerByUid(callingUid)
                    ?: getPackagesForUidLocal(callingUid).firstOrNull { service.isHookEnabled(it) }
                    ?: return@hookAfter

                val hidden = HashSet<String>()
                var removedCount = 0
                val filtered = LinkedHashMap<Any?, Any?>(result.size)
                for ((key, value) in result) {
                    if (key is String && service.shouldHide(caller, key)) {
                        hidden.add(key)
                        removedCount++
                        continue
                    }
                    val list = value as? List<*>
                    if (list != null) {
                        val kept = ArrayList<Any?>(list.size)
                        for (entry in list) {
                            val (overlayPkg, overlayTargetPkg) = extractOverlayPackages(entry)
                            val matchedPkg = when {
                                overlayPkg != null && service.shouldHide(caller, overlayPkg) -> overlayPkg
                                overlayTargetPkg != null && service.shouldHide(caller, overlayTargetPkg) -> overlayTargetPkg
                                else -> null
                            }
                            if (matchedPkg != null) {
                                hidden.add(matchedPkg)
                                removedCount++
                            } else {
                                kept.add(entry)
                            }
                        }
                        if (kept.isNotEmpty() || list.isEmpty()) {
                            filtered[key] = if (kept.size == list.size) value else kept
                        }
                    } else {
                        filtered[key] = value
                    }
                }

                if (removedCount > 0) {
                    logD(TAG) { "@$methodName: $removedCount entries filtered for $callingUid ($caller)" }
                    val last = lastFilteredApp.getAndSet(caller)
                    if (last != caller) logI(TAG) { "@$methodName: query from $caller" }
                    hookData.result = filtered
                    hidden.forEach {
                        dataHolder.putShouldHideUidCache(callingUid, caller, it)
                    }
                    service.increasePMFilterCount(caller, removedCount)
                }
            }

            hookAfter(
                arrayOf(OVERLAY_MANAGER_BINDER_SERVICE_CLASS),
                arrayOf("getDefaultOverlayPackages"),
                0,
            ) { methodName, _, hookData ->
                val callingUid = Binder.getCallingUid()
                if (callingUid == Constants.UID_SYSTEM || callingUid < Process.FIRST_APPLICATION_UID) {
                    return@hookAfter
                }

                val result = hookData.result as? Array<*> ?: return@hookAfter
                if (result.isEmpty()) return@hookAfter

                val caller = dataHolder.findCallerByUid(callingUid)
                    ?: getPackagesForUidLocal(callingUid).firstOrNull { service.isHookEnabled(it) }
                    ?: return@hookAfter

                val hidden = HashSet<String>()
                val kept = ArrayList<String>(result.size)
                for (entry in result) {
                    val pkg = entry as? String ?: continue
                    if (service.shouldHide(caller, pkg)) {
                        hidden.add(pkg)
                    } else {
                        kept.add(pkg)
                    }
                }

                if (hidden.isNotEmpty()) {
                    logD(TAG) { "@$methodName: ${hidden.size} entries filtered for $callingUid ($caller)" }
                    val last = lastFilteredApp.getAndSet(caller)
                    if (last != caller) logI(TAG) { "@$methodName: query from $caller" }
                    hookData.result = kept.toTypedArray()
                    hidden.forEach {
                        dataHolder.putShouldHideUidCache(callingUid, caller, it)
                    }
                    service.increasePMFilterCount(caller, hidden.size)
                }
            }

            // BinaryTransparencyService$BinaryTransparencyServiceImpl
            for (method in binaryTransparencyMethods) {
                hookAfter(
                    arrayOf(BINARY_TRANSPARENCY_SERVICE_IMPL_CLASS),
                    arrayOf(method),
                    1,
                ) { methodName, _, hookData ->
                    val callingUid = Binder.getCallingUid()
                    if (callingUid == Constants.UID_SYSTEM || callingUid < Process.FIRST_APPLICATION_UID) {
                        return@hookAfter
                    }

                    val result = hookData.result as? List<*> ?: return@hookAfter
                    if (result.isEmpty()) return@hookAfter

                    val caller = dataHolder.findCallerByUid(callingUid)
                        ?: getPackagesForUidLocal(callingUid).firstOrNull { service.isHookEnabled(it) }
                        ?: return@hookAfter

                    val hidden = HashSet<String>()
                    val filtered = ArrayList<Any?>(result.size)
                    for (entry in result) {
                        val pkg = extractStringMember(entry, "getPackageName", "packageName")
                        if (pkg != null && service.shouldHide(caller, pkg)) {
                            hidden.add(pkg)
                        } else {
                            filtered.add(entry)
                        }
                    }

                    if (filtered.size != result.size) {
                        val amount = result.size - filtered.size
                        logD(TAG) { "@$methodName: $amount entries filtered for $callingUid ($caller)" }
                        val last = lastFilteredApp.getAndSet(caller)
                        if (last != caller) logI(TAG) { "@$methodName: query from $caller" }
                        hookData.result = filtered
                        hidden.forEach {
                            dataHolder.putShouldHideUidCache(callingUid, caller, it)
                        }
                        service.increasePMFilterCount(caller, amount)
                    }
                }
            }

            // DomainVerificationService.getUriRelativeFilterGroups(String, List) -> Bundle
            hookBeforeMatching(
                DOMAIN_VERIFICATION_SERVICE_CLASS,
                "getUriRelativeFilterGroups",
                {
                    it.parameterCount == 2 &&
                        it.parameterTypes[0] == String::class.java &&
                        List::class.java.isAssignableFrom(it.parameterTypes[1])
                },
            ) { methodName, frame, hookData ->
                val callingUid = Binder.getCallingUid()
                if (callingUid == Constants.UID_SYSTEM || callingUid < Process.FIRST_APPLICATION_UID) {
                    return@hookBeforeMatching
                }

                val targetPkg = frame.getArgument(1) as? String ?: return@hookBeforeMatching
                if (dataHolder.shouldHideFromUid(callingUid, targetPkg) == true) {
                    hookData.result = Bundle()
                    service.increasePMFilterCount(callingUid)
                    logD(TAG) { "@$methodName caller cache: $callingUid, target: $targetPkg" }
                    return@hookBeforeMatching
                }

                val caller = getPackagesForUidLocal(callingUid).firstOrNull {
                    service.shouldHide(it, targetPkg)
                } ?: return@hookBeforeMatching

                logD(TAG) { "@$methodName: filtered $targetPkg for $callingUid ($caller)" }
                val last = lastFilteredApp.getAndSet(caller)
                if (last != caller) logI(TAG) { "@$methodName: query from $caller" }
                hookData.result = Bundle()
                dataHolder.putShouldHideUidCache(callingUid, caller, targetPkg)
                service.increasePMFilterCount(caller)
            }
        }
    }
}
