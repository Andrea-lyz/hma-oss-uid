package org.frknkrc44.hma_oss.zygote.service

import icu.nullptr.hidemyapplist.common.CollectionUtils.removeIfWithCount
import icu.nullptr.hidemyapplist.common.FilterHolder
import icu.nullptr.hidemyapplist.common.PresetCache
import icu.nullptr.hidemyapplist.common.RiskyPackageUtils
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

class HMAServiceDataHolder {
    private class AtomicFilterCount(
        val packageManagerCount: AtomicInteger = AtomicInteger(0),
        val activityLaunchCount: AtomicInteger = AtomicInteger(0),
        val installerCount: AtomicInteger = AtomicInteger(0),
        val settingsCount: AtomicInteger = AtomicInteger(0),
        val othersCount: AtomicInteger = AtomicInteger(0),
    ) {
        fun resetAndGetSum(): Int =
            packageManagerCount.getAndSet(0) +
                activityLaunchCount.getAndSet(0) +
                installerCount.getAndSet(0) +
                settingsCount.getAndSet(0) +
                othersCount.getAndSet(0)
    }

    private data class UidEntry(val caller: String, val queries: MutableSet<String>)

    private val uidHideCache = ConcurrentHashMap<Int, UidEntry>()

    private val uidPackagesCache = ConcurrentHashMap<Int, Array<String>>()

    private val atomicFilterCounts = ConcurrentHashMap<String, AtomicFilterCount>()

    val totalFilterCountAtomic = AtomicInteger(0)

    @Volatile
    var fastUidIndex: FastUidHideIndex? = null

    @Volatile
    var presetCache = PresetCache()
        internal set

    fun getFastUidPolicy(callingUid: Int): FastUidHideIndex.CallerPolicy? =
        fastUidIndex?.forCaller(callingUid)

    fun invalidateFastUidIndex() {
        fastUidIndex = null
    }

    fun getOrCreatePmCounter(caller: String): AtomicInteger =
        atomicFilterCounts.computeIfAbsent(caller) { AtomicFilterCount() }.packageManagerCount

    fun loadFilterHolder(holder: FilterHolder) {
        for ((caller, count) in atomicFilterCounts) {
            if (caller !in holder.filterCounts) {
                count.resetAndGetSum()
            }
        }
        var total = 0
        for ((caller, count) in holder.filterCounts) {
            val target = atomicFilterCounts.computeIfAbsent(caller) { AtomicFilterCount() }
            target.packageManagerCount.set(count.packageManagerCount)
            target.activityLaunchCount.set(count.activityLaunchCount)
            target.installerCount.set(count.installerCount)
            target.settingsCount.set(count.settingsCount)
            target.othersCount.set(count.othersCount)
            total += count.totalCount
        }
        totalFilterCountAtomic.set(total)
    }

    fun addIntoPresetCache(preset: String, packageName: String): Boolean {
        var returnedValue = false

        returnedValue = returnedValue or (presetCache.cache[preset]?.add(packageName) ?: false)
        if (RiskyPackageUtils.instance.appHasGMSConnection(packageName, true)) {
            returnedValue = returnedValue or presetCache.riskyPackageCache.add(packageName)
        }

        return returnedValue
    }

    fun removeFromPresetCache(preset: String, packageName: String): Boolean {
        var returnedValue = false

        returnedValue = returnedValue or (presetCache.cache[preset]?.remove(packageName) ?: false)
        returnedValue = returnedValue or presetCache.riskyPackageCache.remove(packageName)

        return returnedValue
    }

    fun findCallerByUid(uid: Int) = uidHideCache[uid]?.caller

    fun shouldHideFromUid(uid: Int, query: String?): Boolean? {
        if (query == null) return null

        return uidHideCache[uid]?.queries?.contains(query) == true
    }

    fun putShouldHideUidCache(uid: Int, caller: String, query: String) {
        uidHideCache.computeIfAbsent(uid) {
            UidEntry(caller, ConcurrentHashMap.newKeySet())
        }.queries.add(query)
    }

    fun clearUidCache() {
        uidHideCache.clear()
        uidPackagesCache.clear()
    }

    fun increaseFilterCount(
        uid: Int?,
        amount: Int = 1,
        filterType: FilterHolder.FilterType,
        writeFilterCount: () -> Unit,
    ) {
        if (uid == null || amount < 1) return

        val caller = findCallerByUid(uid) ?: return

        return increaseFilterCount(caller, amount, filterType, writeFilterCount)
    }

    fun increaseFilterCount(
        caller: String?,
        amount: Int = 1,
        filterType: FilterHolder.FilterType,
        writeFilterCount: () -> Unit,
    ) {
        if (caller == null || amount < 1) return

        val filterCount = atomicFilterCounts.computeIfAbsent(caller) { AtomicFilterCount() }
        when (filterType) {
            FilterHolder.FilterType.PACKAGE_MANAGER -> filterCount.packageManagerCount.addAndGet(amount)
            FilterHolder.FilterType.ACTIVITY_LAUNCH -> filterCount.activityLaunchCount.addAndGet(amount)
            FilterHolder.FilterType.INSTALLER -> filterCount.installerCount.addAndGet(amount)
            FilterHolder.FilterType.SETTINGS -> filterCount.settingsCount.addAndGet(amount)
            FilterHolder.FilterType.OTHERS -> filterCount.othersCount.addAndGet(amount)
        }
        totalFilterCountAtomic.addAndGet(amount)

        writeFilterCount()
    }

    val totalFilterCount get() = totalFilterCountAtomic.get()

    fun removeFilterCountsNotIn(keys: Collection<String>) {
        var removedTotal = 0
        val it = atomicFilterCounts.entries.iterator()
        while (it.hasNext()) {
            val (key, count) = it.next()
            if (!keys.contains(key)) {
                removedTotal += count.resetAndGetSum()
                it.remove()
            }
        }
        if (removedTotal > 0) {
            totalFilterCountAtomic.addAndGet(-removedTotal)
        }
    }

    fun clearFilterCounts() {
        var cleared = 0
        for (count in atomicFilterCounts.values) {
            cleared += count.resetAndGetSum()
        }
        if (cleared != 0) {
            totalFilterCountAtomic.addAndGet(-cleared)
        }
    }

    fun getDetailedFilterStats(): String {
        val snapshot = FilterHolder()
        for ((caller, count) in atomicFilterCounts) {
            val pm = count.packageManagerCount.get()
            val al = count.activityLaunchCount.get()
            val ins = count.installerCount.get()
            val set = count.settingsCount.get()
            val oth = count.othersCount.get()
            if (pm == 0 && al == 0 && ins == 0 && set == 0 && oth == 0) continue
            snapshot.filterCounts[caller] = FilterHolder.FilterCount(
                packageManagerCount = pm,
                activityLaunchCount = al,
                installerCount = ins,
                settingsCount = set,
                othersCount = oth,
            )
        }
        return snapshot.toString()
    }

    fun getOrPutUidPackageCache(uid: Int, onRequest: () -> Array<String>?): Array<String> {
        val cache = uidPackagesCache[uid]
        if (cache != null) return cache

        val req = onRequest()
        if (req.isNullOrEmpty()) return arrayOf()

        uidPackagesCache[uid] = req
        return req
    }

    fun removeUidFromPackageCache(packageName: String) =
        uidPackagesCache.removeIfWithCount { _, packages -> packageName in packages }
}
