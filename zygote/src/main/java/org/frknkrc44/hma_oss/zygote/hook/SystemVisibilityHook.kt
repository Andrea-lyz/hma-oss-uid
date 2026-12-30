package org.frknkrc44.hma_oss.zygote.hook

import android.content.ComponentName
import android.graphics.drawable.Icon
import android.os.Binder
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
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.MEDIA_METRICS_BINDER_SERVICE_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.ROLE_SERVICE_STUB_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.WINDOW_MANAGER_SERVICE_CLASS
import java.util.concurrent.atomic.AtomicReference

class SystemVisibilityHook : IFrameworkHook {
    override val TAG = "SystemVisibilityHook"

    private val lastFilteredApp = AtomicReference<String?>(null)

    private companion object {
        const val PER_USER_RANGE = 100000

        val roleSingleMethods = arrayOf(
            "getBrowserRoleHolder",
            "getSmsRoleHolder",
            "getEmergencyRoleHolder",
        )
    }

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
        }
    }
}
