package org.frknkrc44.hma_oss.zygote.service

import java.util.concurrent.atomic.AtomicInteger

/**
 * Immutable, lock-free O(1) lookup table for hidden appIds and packages per scoped caller UID.
 *
 * Pure Kotlin (no Android imports) so invariants can be verified directly on the host JVM.
 */
class FastUidHideIndex private constructor(
    private val byCallerUid: Map<Int, CallerPolicy>,
) {
    val callerCount: Int get() = byCallerUid.size

    fun forCaller(callingUid: Int): CallerPolicy? = byCallerUid[callingUid]

    class CallerPolicy(
        val callerPkg: String,
        val appIdState: ByteArray,
        val unusedAppId: Int,
        val hiddenPackages: Set<String>,
        private val pmCounter: AtomicInteger,
        private val totalCounter: AtomicInteger,
        private val onDirty: () -> Unit,
    ) {
        fun stateForAppId(appId: Int): Int = appIdState[appId - FIRST_APP_ID].toInt()

        fun recordPmHit(delta: Int) {
            pmCounter.addAndGet(delta)
            totalCounter.addAndGet(delta)
            if (delta > 0) onDirty()
        }
    }

    data class AppRecord(val uid: Int, val packageName: String)

    companion object {
        const val FIRST_APP_ID = 10000
        const val LAST_APP_ID = 19999
        const val APP_ID_RANGE = LAST_APP_ID - FIRST_APP_ID + 1
        private const val PER_USER_RANGE = 100000

        const val STATE_UNUSED: Byte = 0
        const val STATE_HIDDEN: Byte = 1
        const val STATE_VISIBLE: Byte = 2

        val EMPTY = FastUidHideIndex(emptyMap())

        fun build(
            apps: List<AppRecord>,
            scopedPackages: Set<String>,
            shouldHide: (caller: String, target: String) -> Boolean,
            pmCounterFor: (caller: String) -> AtomicInteger,
            totalCounter: AtomicInteger,
            onDirty: () -> Unit,
        ): FastUidHideIndex {
            if (scopedPackages.isEmpty() || apps.isEmpty()) return EMPTY

            val allPkgsByAppId = HashMap<Int, MutableSet<String>>()
            val pkgsByUid = HashMap<Int, MutableSet<String>>()
            val nonAppPackages = HashSet<String>()

            for (app in apps) {
                if (app.uid < 0 || app.packageName.isEmpty()) continue
                pkgsByUid.getOrPut(app.uid) { LinkedHashSet() }.add(app.packageName)
                val appId = app.uid % PER_USER_RANGE
                if (appId in FIRST_APP_ID..LAST_APP_ID) {
                    allPkgsByAppId.getOrPut(appId) { HashSet() }.add(app.packageName)
                } else {
                    nonAppPackages.add(app.packageName)
                }
            }

            val result = HashMap<Int, CallerPolicy>()
            for ((callerUid, pkgs) in pkgsByUid) {
                val scopedCallers = pkgs.filter { it in scopedPackages }
                if (scopedCallers.isEmpty()) continue

                val primaryCaller = scopedCallers.first()
                val callerAppId = callerUid % PER_USER_RANGE
                val states = ByteArray(APP_ID_RANGE)
                val hiddenPkgs = HashSet<String>()

                for ((appId, targetPkgs) in allPkgsByAppId) {
                    val idx = appId - FIRST_APP_ID
                    if (appId == callerAppId) {
                        states[idx] = STATE_VISIBLE
                        continue
                    }
                    var allHidden = true
                    for (targetPkg in targetPkgs) {
                        val hidden = scopedCallers.any { shouldHide(it, targetPkg) }
                        if (hidden) {
                            hiddenPkgs.add(targetPkg)
                        } else {
                            allHidden = false
                        }
                    }
                    states[idx] = if (allHidden && targetPkgs.isNotEmpty()) {
                        STATE_HIDDEN
                    } else {
                        STATE_VISIBLE
                    }
                }

                for (targetPkg in nonAppPackages) {
                    if (scopedCallers.any { shouldHide(it, targetPkg) }) {
                        hiddenPkgs.add(targetPkg)
                    }
                }

                var unusedAppId = -1
                for (appId in LAST_APP_ID downTo FIRST_APP_ID) {
                    if (states[appId - FIRST_APP_ID] == STATE_UNUSED) {
                        unusedAppId = appId
                        break
                    }
                }

                result[callerUid] = CallerPolicy(
                    callerPkg = primaryCaller,
                    appIdState = states,
                    unusedAppId = unusedAppId,
                    hiddenPackages = hiddenPkgs,
                    pmCounter = pmCounterFor(primaryCaller),
                    totalCounter = totalCounter,
                    onDirty = onDirty,
                )
            }

            return if (result.isEmpty()) EMPTY else FastUidHideIndex(result)
        }
    }
}
