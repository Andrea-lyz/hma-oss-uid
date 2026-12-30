package org.frknkrc44.hma_oss.zygote.hook

import android.content.ComponentName
import android.content.pm.ResolveInfo
import android.os.Build
import com.v7878.unsafe.Reflection.getDeclaredMethods
import com.v7878.unsafe.invoke.EmulatedStackFrame
import icu.nullptr.hidemyapplist.common.Constants
import org.frknkrc44.hma_oss.zygote.service.HookData
import org.frknkrc44.hma_oss.zygote.util.Logcat.logD
import org.frknkrc44.hma_oss.zygote.util.ZLUtils.getArgument
import org.frknkrc44.hma_oss.zygote.util.ZLUtils.getIntField
import org.frknkrc44.hma_oss.zygote.util.ZLUtils.getObjectField
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.BROADCAST_FILTER_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.BROADCAST_PROCESS_QUEUE_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.BROADCAST_QUEUE_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.BROADCAST_QUEUE_IMPL_CLASS
import org.frknkrc44.hma_oss.zygote.util.ZygoteConstants.BROADCAST_SKIP_POLICY_CLASS
import java.lang.reflect.Method

class BroadcastHook : IFrameworkHook {
    override val TAG = "BroadcastHook"

    private val modernHooks = Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM
    private val hasSkipPolicy = Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE

    @Volatile
    private var setDeliveryStateMethod: Method? = null

    override fun load() {
        hooker.apply {
            var skipPolicyInstalled = false
            if (hasSkipPolicy) {
                // Match the public 2-arg dispatch entry shouldSkipMessage(BroadcastRecord, Object)
                // which gates both dynamic BroadcastFilter and manifest ResolveInfo receivers.
                hookBeforeMatching(
                    BROADCAST_SKIP_POLICY_CLASS,
                    "shouldSkipMessage",
                    predicate = { exec ->
                        exec.parameterCount == 2 && exec.parameterTypes[1] == Any::class.java
                    },
                    hook = ::shouldSkipMessageHook,
                )
                skipPolicyInstalled = isHookAvailable(BROADCAST_SKIP_POLICY_CLASS, "shouldSkipMessage")
            }

            if (modernHooks) {
                if (!skipPolicyInstalled) {
                    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.CINNAMON_BUN ||
                        Build.VERSION.SDK_INT_FULL < Build.VERSION_CODES_FULL.CINNAMON_BUN_2) {
                        hookBefore(
                            BROADCAST_PROCESS_QUEUE_CLASS,
                            "enqueueOutgoingBroadcast",
                            hook = ::enqueueBroadcastProcessQueue,
                        )
                    }

                    hookBefore(
                        BROADCAST_PROCESS_QUEUE_CLASS,
                        "enqueueOrReplaceBroadcast",
                        hook = ::enqueueBroadcastProcessQueue,
                    )
                }
            } else {
                // On Android 10-13 BroadcastQueue handles all broadcasts; on Android 14
                // BroadcastQueueImpl only runs if legacy broadcast queue is active, so it
                // is mutually exclusive with BroadcastQueueModernImpl + BroadcastSkipPolicy.
                val targetClass = if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    BROADCAST_QUEUE_CLASS
                } else {
                    BROADCAST_QUEUE_IMPL_CLASS
                }

                hookBefore(
                    targetClass,
                    "enqueueParallelBroadcastLocked",
                    hook = ::enqueueLegacyBroadcastLocked,
                )

                hookBefore(
                    targetClass,
                    "enqueueOrderedBroadcastLocked",
                    hook = ::enqueueLegacyBroadcastLocked,
                )
            }
        }
    }

    private fun shouldSkipMessageHook(
        methodName: String,
        frame: EmulatedStackFrame,
        hookData: HookData,
    ) {
        val record = frame.getArgument(1) ?: return
        val target = frame.getArgument(2) ?: return
        val callers = extractCallers(record)
        if (callers.isEmpty()) return

        val matchedCaller = findHidingCaller(callers, target) ?: return
        val targetPkgs = extractTargetPackages(target)
        logD(TAG) { "@$methodName: hiding broadcast receiver from $matchedCaller -> $targetPkgs" }
        hookData.result = "HMA sender policy"
        service.increaseALFilterCount(matchedCaller)
    }

    private fun enqueueBroadcastProcessQueue(
        methodName: String,
        frame: EmulatedStackFrame,
        @Suppress("unused") hookData: HookData,
    ) {
        val record = frame.getArgument(1) ?: return
        val callers = extractCallers(record)
        if (callers.isEmpty()) return

        val receivers = runCatching {
            getObjectField(record, "receivers") as? List<*>
        }.getOrNull()
        if (receivers.isNullOrEmpty()) return

        val recordIndex = frame.getArgument(2) as? Int
        if (recordIndex != null && recordIndex in receivers.indices) {
            val matchedCaller = findHidingCaller(callers, receivers[recordIndex])
            if (matchedCaller != null) {
                logD(TAG) { "@$methodName: skipping receiver[$recordIndex] from $matchedCaller" }
                skipDelivery(record, recordIndex)
                service.increaseALFilterCount(matchedCaller)
            }
            return
        }

        // Explicit fallback when signature lacks recordIndex: only inspect each receiver individually.
        val component = runCatching {
            getObjectField(record, "targetComp") as? ComponentName
        }.getOrNull()
        if (component != null) {
            val matchedCaller = callers.firstOrNull {
                service.shouldHideActivityLaunch(it, component.packageName)
            }
            if (matchedCaller != null) {
                logD(TAG) { "@$methodName: insecure query from $matchedCaller, target: $component" }
                for (i in receivers.indices) skipDelivery(record, i)
                service.increaseALFilterCount(matchedCaller)
            }
            return
        }

        var skipped = 0
        var lastCaller: String? = null
        for (i in receivers.indices) {
            val matchedCaller = findHidingCaller(callers, receivers[i])
            if (matchedCaller != null) {
                skipDelivery(record, i)
                skipped++
                lastCaller = matchedCaller
            }
        }
        if (skipped > 0 && lastCaller != null) {
            logD(TAG) { "@$methodName: skipped $skipped dynamic/implicit receiver(s) from $lastCaller" }
            service.increaseALFilterCount(lastCaller, skipped)
        }
    }

    private fun enqueueLegacyBroadcastLocked(
        methodName: String,
        frame: EmulatedStackFrame,
        @Suppress("unused") hookData: HookData,
    ) {
        val record = frame.getArgument(1) ?: return
        val callers = extractCallers(record)
        if (callers.isEmpty()) return

        @Suppress("UNCHECKED_CAST")
        val receivers = runCatching {
            getObjectField(record, "receivers") as? MutableList<Any?>
        }.getOrNull()
        if (receivers.isNullOrEmpty()) return

        val component = runCatching {
            getObjectField(record, "targetComp") as? ComponentName
        }.getOrNull()
        if (component != null) {
            val matchedCaller = callers.firstOrNull {
                service.shouldHideActivityLaunch(it, component.packageName)
            }
            if (matchedCaller != null) {
                logD(TAG) { "@$methodName: insecure query from $matchedCaller, target: $component" }
                receivers.clear()
                service.increaseALFilterCount(matchedCaller)
            }
            return
        }

        // Implicit broadcast (targetComp == null): strip only hidden dynamic/manifest receivers
        // while keeping visible receivers intact.
        var removed = 0
        var lastCaller: String? = null
        for (i in receivers.indices.reversed()) {
            val matchedCaller = findHidingCaller(callers, receivers[i])
            if (matchedCaller != null) {
                receivers.removeAt(i)
                removed++
                lastCaller = matchedCaller
            }
        }
        if (removed > 0 && lastCaller != null) {
            logD(TAG) { "@$methodName: filtered $removed implicit receiver(s) from $lastCaller" }
            service.increaseALFilterCount(lastCaller, removed)
        }
    }

    private fun extractCallers(record: Any): List<String> {
        val callingUid = runCatching { getIntField(record, "callingUid") }.getOrDefault(-1)
        if (callingUid == Constants.UID_SYSTEM || (callingUid in 0..9999)) return emptyList()

        val callerPkg = runCatching { getObjectField(record, "callerPackage") as? String }.getOrNull()
        if (!callerPkg.isNullOrEmpty()) {
            return if (service.isHookEnabled(callerPkg)) listOf(callerPkg) else emptyList()
        }
        if (callingUid > 0) {
            return getPackagesForUidLocal(callingUid).filter { service.isHookEnabled(it) }
        }
        return emptyList()
    }

    private fun extractTargetPackages(receiver: Any?): List<String> {
        if (receiver == null) return emptyList()
        if (receiver is ResolveInfo) {
            val pkg = receiver.activityInfo?.packageName
                ?: receiver.activityInfo?.applicationInfo?.packageName
            return if (!pkg.isNullOrEmpty()) listOf(pkg) else emptyList()
        }
        if (receiver.javaClass.name == BROADCAST_FILTER_CLASS) {
            val pkg = runCatching { getObjectField(receiver, "packageName") as? String }.getOrNull()
            if (!pkg.isNullOrEmpty()) return listOf(pkg)
            val owningUid = runCatching { getIntField(receiver, "owningUid") }.getOrDefault(-1)
            if (owningUid > 0) return getPackagesForUidLocal(owningUid).toList()
        }
        return emptyList()
    }

    private fun findHidingCaller(callers: List<String>, receiver: Any?): String? {
        val targetPkgs = extractTargetPackages(receiver)
        if (targetPkgs.isEmpty()) return null
        for (caller in callers) {
            if (targetPkgs.any { target -> service.shouldHideActivityLaunch(caller, target) }) {
                return caller
            }
        }
        return null
    }

    private fun skipDelivery(record: Any, index: Int) {
        if (setDeliveryStateMethod == null) {
            setDeliveryStateMethod = getDeclaredMethods(record.javaClass).firstOrNull {
                it.name == "setDeliveryState"
            }
            setDeliveryStateMethod?.isAccessible = true
        }

        val retValue: Array<Any> = when (setDeliveryStateMethod?.parameterCount ?: 0) {
            3 -> arrayOf(index, 2, "sender policy")
            4 -> arrayOf(index, 2, "sender policy", -1)
            else -> return
        }

        setDeliveryStateMethod?.invoke(record, *retValue)
    }
}
