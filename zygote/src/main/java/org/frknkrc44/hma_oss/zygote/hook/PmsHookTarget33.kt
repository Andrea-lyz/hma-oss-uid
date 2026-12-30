package org.frknkrc44.hma_oss.zygote.hook

import android.annotation.SuppressLint
import android.content.pm.PackageManager
import android.os.Binder
import android.os.Build
import androidx.annotation.RequiresApi
import icu.nullptr.hidemyapplist.common.Constants
import icu.nullptr.hidemyapplist.common.OSUtils
import org.frknkrc44.hma_oss.zygote.service.FastUidHideIndex
import org.frknkrc44.hma_oss.zygote.util.CollectionUtils.firstOrNullWithType
import org.frknkrc44.hma_oss.zygote.util.PackageSettingsUtils.getPackageName
import org.frknkrc44.hma_oss.zygote.util.ZLUtils.dumpArgs
import org.frknkrc44.hma_oss.zygote.util.ZLUtils.getArgument
import org.frknkrc44.hma_oss.zygote.util.ZLUtils.setArgument
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.APPS_FILTER_IMPL_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.COMPUTER_ENGINE_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.IPACKAGE_MANAGER_BASE_CLASS

@SuppressLint("PrivateApi")
@RequiresApi(Build.VERSION_CODES.TIRAMISU)
open class PmsHookTarget33 : PmsHookTargetBase() {
    override val TAG = "PmsHookTarget33"

    @Suppress("UNCHECKED_CAST")
    override fun load() {
        hooker.apply {
            if (Build.VERSION.SDK_INT >= 35) {
                hookBefore(IPACKAGE_MANAGER_BASE_CLASS, "checkUidPermission", 2) { _, frame, result ->
                    val callerUid = Binder.getCallingUid()
                    val targetUid = frame.getArgument(2) as? Int
                    if (UidPermissionVisibility.shouldDeny(
                            callerUid,
                            targetUid,
                            { !pms.getPackagesForUid(targetUid!!).isNullOrEmpty() },
                            {
                                getPackagesForUidLocal(callerUid).any { pkg ->
                                    service.isHookEnabled(pkg)
                                }
                            },
                        )) {
                        result.result = PackageManager.PERMISSION_DENIED
                    }
                }
            }

            // Samsung related fix
            if (OSUtils.isSamsung()) {
                hookAfter(
                    COMPUTER_ENGINE_CLASS,
                    "generatePackageInfo",
                ) { methodName, frame, hookData ->
                    applyPackageHiding(
                        methodName,
                        hookData,
                        { Binder.getCallingUid() },
                        { getPackageName(frame.getArgument(1)) },
                        ::getPackagesForUidLocal,
                        null,
                    )
                }
            } else {
                hookBefore(
                    COMPUTER_ENGINE_CLASS,
                    "addPackageHoldingPermissions",
                ) { methodName, frame, hookData ->
                    applyPackageHiding(
                        methodName,
                        hookData,
                        { Binder.getCallingUid() },
                        { getPackageName(frame.getArgument(2)) },
                        ::getPackagesForUidLocal,
                        null,
                    )
                }
            }

            // Constant-time short-circuit for scoped callers before ComputerEngine touches mSettings/AppsFilter.
            hookBefore(
                arrayOf(COMPUTER_ENGINE_CLASS),
                arrayOf("getNameForUid"),
                1,
            ) { _, frame, hookData ->
                val callingUid = Binder.getCallingUid()
                val policy = dataHolder.getFastUidPolicy(callingUid) ?: return@hookBefore
                val targetUid = frame.getArgument(1) as? Int ?: return@hookBefore
                val appId = targetUid % 100000
                if (appId in FastUidHideIndex.FIRST_APP_ID..FastUidHideIndex.LAST_APP_ID) {
                    val state = policy.stateForAppId(appId)
                    if (state != FastUidHideIndex.STATE_VISIBLE.toInt()) {
                        policy.recordPmHit(state)
                        hookData.result = null
                    }
                }
            }

            hookBefore(
                arrayOf(COMPUTER_ENGINE_CLASS),
                arrayOf("getPackagesForUidInternalBody"),
                4,
            ) { _, frame, hookData ->
                val callingUid = frame.getArgument(1) as? Int ?: return@hookBefore
                val policy = dataHolder.getFastUidPolicy(callingUid) ?: return@hookBefore
                val appId = frame.getArgument(3) as? Int ?: return@hookBefore
                if (appId in FastUidHideIndex.FIRST_APP_ID..FastUidHideIndex.LAST_APP_ID) {
                    val state = policy.stateForAppId(appId)
                    if (state != FastUidHideIndex.STATE_VISIBLE.toInt()) {
                        policy.recordPmHit(state)
                        hookData.result = null
                    }
                }
            }

            hookBefore(
                arrayOf(COMPUTER_ENGINE_CLASS),
                arrayOf("getNamesForUids"),
                1,
            ) { _, frame, hookData ->
                val callingUid = Binder.getCallingUid()
                val policy = dataHolder.getFastUidPolicy(callingUid) ?: return@hookBefore
                val uids = frame.getArgument(1) as? IntArray ?: return@hookBefore
                if (uids.isEmpty()) return@hookBefore

                var hasVisible = false
                var hiddenHits = 0
                for (uid in uids) {
                    val appId = uid % 100000
                    if (appId in FastUidHideIndex.FIRST_APP_ID..FastUidHideIndex.LAST_APP_ID) {
                        val state = policy.stateForAppId(appId)
                        if (state == FastUidHideIndex.STATE_HIDDEN.toInt()) {
                            hiddenHits++
                        } else if (state == FastUidHideIndex.STATE_VISIBLE.toInt()) {
                            hasVisible = true
                        }
                    } else {
                        hasVisible = true
                    }
                }

                if (!hasVisible) {
                    policy.recordPmHit(hiddenHits)
                    hookData.result = arrayOfNulls<String>(uids.size)
                    return@hookBefore
                }

                if (hiddenHits > 0 && policy.unusedAppId >= FastUidHideIndex.FIRST_APP_ID) {
                    val sanitized = uids.clone()
                    for (i in sanitized.indices) {
                        val uid = sanitized[i]
                        val appId = uid % 100000
                        if (appId in FastUidHideIndex.FIRST_APP_ID..FastUidHideIndex.LAST_APP_ID &&
                            policy.stateForAppId(appId) == FastUidHideIndex.STATE_HIDDEN.toInt()
                        ) {
                            sanitized[i] = (uid / 100000) * 100000 + policy.unusedAppId
                        }
                    }
                    policy.recordPmHit(hiddenHits)
                    frame.setArgument(1, sanitized)
                }
            }

            hookBefore(
                arrayOf(COMPUTER_ENGINE_CLASS),
                arrayOf("getPackageInfoInternalBody"),
                5,
            ) { _, frame, hookData ->
                val filterCallingUid = frame.getArgument(4) as? Int ?: return@hookBefore
                val policy = dataHolder.getFastUidPolicy(filterCallingUid) ?: return@hookBefore
                val pkg = frame.getArgument(1) as? String ?: return@hookBefore
                if (pkg in policy.hiddenPackages) {
                    policy.recordPmHit(1)
                    hookData.result = null
                }
            }

            hookBefore(
                arrayOf(COMPUTER_ENGINE_CLASS),
                arrayOf("getApplicationInfoInternalBody"),
                4,
            ) { _, frame, hookData ->
                val filterCallingUid = frame.getArgument(3) as? Int ?: return@hookBefore
                val policy = dataHolder.getFastUidPolicy(filterCallingUid) ?: return@hookBefore
                val pkg = frame.getArgument(1) as? String ?: return@hookBefore
                if (pkg in policy.hiddenPackages) {
                    policy.recordPmHit(1)
                    hookData.result = null
                }
            }

            hookAfter(
                COMPUTER_ENGINE_CLASS,
                "getPackageInfoInternal",
            ) { methodName, frame, hookData ->
                if (hookData.result == null) return@hookAfter
                val args = frame.dumpArgs()

                applyPackageHiding(
                    methodName,
                    hookData,
                    { args.firstOrNullWithType() },
                    { args.firstOrNullWithType() },
                    ::getPackagesForUidLocal,
                    null,
                )
            }

            hookAfter(
                COMPUTER_ENGINE_CLASS,
                "getApplicationInfoInternal",
            ) { methodName, frame, hookData ->
                if (hookData.result == null) return@hookAfter
                val args = frame.dumpArgs()

                applyPackageHiding(
                    methodName,
                    hookData,
                    { args.firstOrNullWithType() },
                    { args.firstOrNullWithType() },
                    ::getPackagesForUidLocal,
                    null,
                )
            }

            hookBefore(
                APPS_FILTER_IMPL_CLASS,
                "shouldFilterApplication",
            ) { methodName, frame, hookData ->
                val callingUid = frame.getArgument(2) as? Int ?: return@hookBefore
                if (callingUid == Constants.UID_SYSTEM) return@hookBefore

                val fastIndex = dataHolder.fastUidIndex
                if (fastIndex != null) {
                    val policy = fastIndex.forCaller(callingUid) ?: return@hookBefore
                    val targetPkg = getPackageName(frame.getArgument(4)) ?: return@hookBefore
                    if (targetPkg in policy.hiddenPackages) {
                        policy.recordPmHit(1)
                        hookData.result = true
                    }
                    return@hookBefore
                }

                applyPackageHiding(
                    methodName,
                    hookData,
                    { callingUid },
                    { getPackageName(frame.getArgument(4)) },
                    ::getPackagesForUidLocal,
                    true,
                )
            }
        }
    }
}
