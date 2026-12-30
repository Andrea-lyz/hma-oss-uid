package org.frknkrc44.hma_oss.zygote.hook

import android.os.Binder
import android.os.Process
import icu.nullptr.hidemyapplist.common.Constants
import org.frknkrc44.hma_oss.zygote.service.FastUidHideIndex
import org.frknkrc44.hma_oss.zygote.util.Logcat.logD
import org.frknkrc44.hma_oss.zygote.util.Logcat.logI
import org.frknkrc44.hma_oss.zygote.util.ZLUtils.getArgument
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.DEVICE_IDLE_BINDER_SERVICE_CLASS
import java.util.concurrent.atomic.AtomicReference

class DeviceIdleHook : IFrameworkHook {
    override val TAG = "DeviceIdleHook"

    private val lastFilteredApp = AtomicReference<String?>(null)

    private companion object {
        const val PER_USER_RANGE = 100000

        val appIdMethods = arrayOf(
            "getAppIdWhitelist",
            "getAppIdWhitelistExceptIdle",
            "getAppIdUserWhitelist",
            "getAppIdTempWhitelist",
        )

        val stringArrayMethods = arrayOf(
            "getFullPowerWhitelist",
            "getFullPowerWhitelistExceptIdle",
            "getUserPowerWhitelist",
            "getSystemPowerWhitelist",
            "getSystemPowerWhitelistExceptIdle",
            "getRemovedSystemPowerWhitelistApps",
        )

        val queryMethods = arrayOf(
            "isPowerSaveWhitelistApp",
            "isPowerSaveWhitelistExceptIdleApp",
        )
    }

    override fun load() {
        hooker.apply {
            for (method in appIdMethods) {
                hookAfter(
                    arrayOf(DEVICE_IDLE_BINDER_SERVICE_CLASS),
                    arrayOf(method),
                    0,
                ) { methodName, _, hookData ->
                    val callingUid = Binder.getCallingUid()
                    if (callingUid == Constants.UID_SYSTEM || callingUid < Process.FIRST_APPLICATION_UID) {
                        return@hookAfter
                    }

                    val result = hookData.result as? IntArray ?: return@hookAfter
                    if (result.isEmpty()) return@hookAfter

                    val callerAppId = callingUid % PER_USER_RANGE
                    val callerUserId = callingUid / PER_USER_RANGE
                    val fastPolicy = dataHolder.fastUidIndex?.forCaller(callingUid)

                    if (fastPolicy != null) {
                        var removed = 0
                        val kept = IntArray(result.size)
                        var keptCount = 0
                        for (appId in result) {
                            val shouldDrop = appId in FastUidHideIndex.FIRST_APP_ID..FastUidHideIndex.LAST_APP_ID &&
                                appId != callerAppId &&
                                fastPolicy.stateForAppId(appId) == FastUidHideIndex.STATE_HIDDEN.toInt()
                            if (shouldDrop) {
                                removed++
                            } else {
                                kept[keptCount++] = appId
                            }
                        }
                        if (removed > 0) {
                            val caller = fastPolicy.callerPkg
                            logD(TAG) { "@$methodName: $removed appIds filtered (fast) for $callingUid ($caller)" }
                            val last = lastFilteredApp.getAndSet(caller)
                            if (last != caller) logI(TAG) { "@$methodName: query from $caller" }
                            hookData.result = kept.copyOf(keptCount)
                            fastPolicy.recordPmHit(removed)
                        }
                        return@hookAfter
                    }

                    val caller = dataHolder.findCallerByUid(callingUid)
                        ?: getPackagesForUidLocal(callingUid).firstOrNull { service.isHookEnabled(it) }
                        ?: return@hookAfter

                    val hidden = HashSet<String>()
                    val kept = IntArray(result.size)
                    var keptCount = 0
                    var removed = 0
                    for (appId in result) {
                        if (appId < Process.FIRST_APPLICATION_UID || appId == callerAppId) {
                            kept[keptCount++] = appId
                            continue
                        }
                        val targetPkgs = getPackagesForUidLocal(callerUserId * PER_USER_RANGE + appId)
                        if (targetPkgs.isNotEmpty() && targetPkgs.all { service.shouldHide(caller, it) }) {
                            removed++
                            hidden.addAll(targetPkgs)
                        } else {
                            kept[keptCount++] = appId
                        }
                    }

                    if (removed > 0) {
                        logD(TAG) { "@$methodName: $removed appIds filtered for $callingUid ($caller)" }
                        val last = lastFilteredApp.getAndSet(caller)
                        if (last != caller) logI(TAG) { "@$methodName: query from $caller" }
                        hookData.result = kept.copyOf(keptCount)
                        hidden.forEach {
                            dataHolder.putShouldHideUidCache(callingUid, caller, it)
                        }
                        service.increasePMFilterCount(caller, removed)
                    }
                }
            }

            for (method in stringArrayMethods) {
                hookAfter(
                    arrayOf(DEVICE_IDLE_BINDER_SERVICE_CLASS),
                    arrayOf(method),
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
            }

            for (method in queryMethods) {
                hookBefore(
                    arrayOf(DEVICE_IDLE_BINDER_SERVICE_CLASS),
                    arrayOf(method),
                    1,
                ) { methodName, frame, hookData ->
                    val callingUid = Binder.getCallingUid()
                    if (callingUid == Constants.UID_SYSTEM || callingUid < Process.FIRST_APPLICATION_UID) {
                        return@hookBefore
                    }

                    val targetPkg = frame.getArgument(1) as? String ?: return@hookBefore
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
}
