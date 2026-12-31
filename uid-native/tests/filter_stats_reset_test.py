"""Run production HMAServiceDataHolder + FastUidHideIndex reset regression test on the host JVM."""
from pathlib import Path
import os
import shutil
import subprocess
import time

source = Path(__file__).resolve().parents[2]
fixture = source.parent / 'evidence' / ('filter-stats-reset-' + str(time.time_ns()))
fixture.mkdir(parents=True)

data_holder = source / 'zygote/src/main/java/org/frknkrc44/hma_oss/zygote/service/HMAServiceDataHolder.kt'
fast_index = source / 'zygote/src/main/java/org/frknkrc44/hma_oss/zygote/service/FastUidHideIndex.kt'
collection_utils = source / 'common/src/main/java/icu/nullptr/hidemyapplist/common/CollectionUtils.kt'

stubs = fixture / 'Stubs.kt'
stubs.write_text('''package icu.nullptr.hidemyapplist.common

class PresetCache {
    val cache: MutableMap<String, MutableSet<String>> = mutableMapOf()
    val riskyPackageCache: MutableSet<String> = mutableSetOf()
}

class RiskyPackageUtils {
    fun appHasGMSConnection(packageName: String, refresh: Boolean = false): Boolean = false

    companion object {
        val instance = RiskyPackageUtils()
    }
}

data class FilterHolder(
    val filterCounts: MutableMap<String, FilterCount> = linkedMapOf(),
) {
    data class FilterCount(
        var packageManagerCount: Int = 0,
        var activityLaunchCount: Int = 0,
        var installerCount: Int = 0,
        var settingsCount: Int = 0,
        var othersCount: Int = 0,
    ) {
        val totalCount: Int
            get() = packageManagerCount +
                activityLaunchCount +
                installerCount +
                settingsCount +
                othersCount
    }

    val totalCount: Int get() = filterCounts.values.sumOf { it.totalCount }

    enum class FilterType {
        PACKAGE_MANAGER,
        ACTIVITY_LAUNCH,
        INSTALLER,
        SETTINGS,
        OTHERS,
    }

    override fun toString(): String {
        val sb = StringBuilder()
        sb.append("{\\"filterCounts\\":{")
        var first = true
        for ((k, v) in filterCounts) {
            if (!first) sb.append(',')
            first = false
            sb.append('"').append(escapeJson(k)).append("\\":{")
            sb.append("\\"packageManagerCount\\":").append(v.packageManagerCount)
            sb.append(",\\"activityLaunchCount\\":").append(v.activityLaunchCount)
            sb.append(",\\"installerCount\\":").append(v.installerCount)
            sb.append(",\\"settingsCount\\":").append(v.settingsCount)
            sb.append(",\\"othersCount\\":").append(v.othersCount)
            sb.append('}')
        }
        sb.append("}}")
        return sb.toString()
    }

    companion object {
        private val outerRegex = Regex("\\"filterCounts\\"\\\\s*:\\\\s*\\\\{(.*)\\\\}\\\\s*\\\\}\\\\s*$")
        private val entryRegex = Regex("\\"((?:\\\\\\\\.|[^\\"\\\\\\\\])*)\\"\\\\s*:\\\\s*\\\\{([^}]*)\\\\}")
        private val fieldRegex = Regex("\\"([A-Za-z]+)\\"\\\\s*:\\\\s*(-?\\\\d+)")

        private fun escapeJson(s: String): String =
            s.replace("\\\\", "\\\\\\\\").replace("\\"", "\\\\\\"")

        private fun unescapeJson(s: String): String =
            s.replace("\\\\\\"", "\\"").replace("\\\\\\\\", "\\\\")

        fun parse(json: String): FilterHolder {
            val holder = FilterHolder()
            val outer = outerRegex.find(json) ?: error("Invalid FilterHolder JSON: $json")
            val body = outer.groupValues[1]
            for (m in entryRegex.findAll(body)) {
                val key = unescapeJson(m.groupValues[1])
                val fields = m.groupValues[2]
                val fc = FilterCount()
                for (fm in fieldRegex.findAll(fields)) {
                    val value = fm.groupValues[2].toInt()
                    when (fm.groupValues[1]) {
                        "packageManagerCount" -> fc.packageManagerCount = value
                        "activityLaunchCount" -> fc.activityLaunchCount = value
                        "installerCount" -> fc.installerCount = value
                        "settingsCount" -> fc.settingsCount = value
                        "othersCount" -> fc.othersCount = value
                    }
                }
                holder.filterCounts[key] = fc
            }
            return holder
        }
    }
}
''', encoding='utf-8')

main = fixture / 'Main.kt'
main.write_text('''package org.frknkrc44.hma_oss.zygote.service

import icu.nullptr.hidemyapplist.common.FilterHolder
import java.io.File

fun main() {
    val callerPkg = "com.detector.app"
    val callerUid = 10010
    val hiddenPkg = "com.hidden.app"
    val hiddenUid = 10020

    val dataHolder = HMAServiceDataHolder()
    var dirtyCount = 0

    // 1. Building FastUidHideIndex creates 0-count entry without polluting detailed stats.
    val index = FastUidHideIndex.build(
        apps = listOf(
            FastUidHideIndex.AppRecord(callerUid, callerPkg),
            FastUidHideIndex.AppRecord(hiddenUid, hiddenPkg),
        ),
        scopedPackages = setOf(callerPkg),
        shouldHide = { caller, target -> caller == callerPkg && target == hiddenPkg },
        pmCounterFor = dataHolder::getOrCreatePmCounter,
        totalCounter = dataHolder.totalFilterCountAtomic,
        onDirty = { dirtyCount++ },
    )
    dataHolder.fastUidIndex = index
    val policy = dataHolder.getFastUidPolicy(callerUid)
        ?: error("Expected CallerPolicy for $callerUid")

    check(dataHolder.totalFilterCount == 0)
    val initialParsed = FilterHolder.parse(dataHolder.getDetailedFilterStats())
    check(initialParsed.filterCounts.isEmpty()) { "Expected empty initial stats, got $initialParsed" }
    println("PASS step1 initial-zero-omitted")

    // 2. Fast-path PM hits + slow-path settings hits both aggregate correctly.
    policy.recordPmHit(3)
    dataHolder.increaseFilterCount(callerPkg, 2, FilterHolder.FilterType.SETTINGS) { dirtyCount++ }
    check(dirtyCount == 2) { "Expected dirtyCount=2, got $dirtyCount" }
    check(dataHolder.totalFilterCount == 5) { "Expected total=5, got ${dataHolder.totalFilterCount}" }
    val preClear = FilterHolder.parse(dataHolder.getDetailedFilterStats())
    val preEntry = preClear.filterCounts[callerPkg] ?: error("Missing $callerPkg in $preClear")
    check(preEntry.packageManagerCount == 3 && preEntry.settingsCount == 2 && preEntry.totalCount == 5) {
        "Unexpected pre-clear entry: $preEntry"
    }
    println("PASS step2 pre-clear-hits")

    // 3. Clearing filter counts WITHOUT rebuilding FastUidHideIndex zeroes total and hides empty entries.
    dataHolder.clearFilterCounts()
    check(dataHolder.totalFilterCount == 0) { "Expected total=0 after clear, got ${dataHolder.totalFilterCount}" }
    val postClear = FilterHolder.parse(dataHolder.getDetailedFilterStats())
    check(postClear.filterCounts.isEmpty()) { "Expected empty stats after clear, got $postClear" }
    println("PASS step3 clear-in-place-zeroes")

    // 4. Subsequent fast-path hits on the SAME cached CallerPolicy still appear in total + detail.
    policy.recordPmHit(4)
    check(dirtyCount == 3) { "Expected dirtyCount=3, got $dirtyCount" }
    check(dataHolder.totalFilterCount == 4) { "Expected total=4 after post-clear hit, got ${dataHolder.totalFilterCount}" }
    val postHitJson = dataHolder.getDetailedFilterStats()
    val postHit = FilterHolder.parse(postHitJson)
    val postEntry = postHit.filterCounts[callerPkg] ?: error("Missing $callerPkg after post-clear hit: $postHit")
    check(postEntry.packageManagerCount == 4 && postEntry.settingsCount == 0 && postEntry.totalCount == 4) {
        "Unexpected post-clear entry: $postEntry"
    }
    println("PASS step4 post-clear-fast-path-counted")

    // 5. Persisting JSON to disk and reloading into a fresh holder preserves totals and details.
    val tmpFile = File.createTempFile("filter-count-regression-", ".json")
    try {
        tmpFile.writeText(postHitJson, Charsets.UTF_8)
        val reloaded = FilterHolder.parse(tmpFile.readText(Charsets.UTF_8))
        val freshHolder = HMAServiceDataHolder()
        freshHolder.loadFilterHolder(reloaded)
        check(freshHolder.totalFilterCount == 4) {
            "Expected freshHolder total=4, got ${freshHolder.totalFilterCount}"
        }
        val freshParsed = FilterHolder.parse(freshHolder.getDetailedFilterStats())
        val freshEntry = freshParsed.filterCounts[callerPkg]
            ?: error("Missing $callerPkg in freshHolder: $freshParsed")
        check(freshEntry.packageManagerCount == 4 && freshEntry.totalCount == 4) {
            "Unexpected freshHolder entry: $freshEntry"
        }
    } finally {
        tmpFile.delete()
    }
    println("PASS step5 persist-round-trip")

    // 6. loadFilterHolder on an active holder keeps cached CallerPolicy pmCounter reference live.
    val loadedHolder = FilterHolder(
        filterCounts = linkedMapOf(
            callerPkg to FilterHolder.FilterCount(packageManagerCount = 10, othersCount = 1),
        )
    )
    dataHolder.loadFilterHolder(loadedHolder)
    check(dataHolder.totalFilterCount == 11) { "Expected total=11 after load, got ${dataHolder.totalFilterCount}" }
    policy.recordPmHit(2)
    check(dataHolder.totalFilterCount == 13) { "Expected total=13 after hit on loaded holder, got ${dataHolder.totalFilterCount}" }
    val afterLoadHit = FilterHolder.parse(dataHolder.getDetailedFilterStats())
    val afterLoadEntry = afterLoadHit.filterCounts[callerPkg]
        ?: error("Missing $callerPkg after load+hit: $afterLoadHit")
    check(afterLoadEntry.packageManagerCount == 12 && afterLoadEntry.othersCount == 1 && afterLoadEntry.totalCount == 13) {
        "Unexpected after-load entry: $afterLoadEntry"
    }
    println("PASS step6 load-preserves-counter-ref")

    // 7. removeFilterCountsNotIn drops out-of-scope entries and decrements totalFilterCount cleanly.
    dataHolder.removeFilterCountsNotIn(listOf("com.other.app"))
    check(dataHolder.totalFilterCount == 0) { "Expected total=0 after remove, got ${dataHolder.totalFilterCount}" }
    val afterRemove = FilterHolder.parse(dataHolder.getDetailedFilterStats())
    check(afterRemove.filterCounts.isEmpty()) { "Expected empty stats after remove, got $afterRemove" }
    println("PASS step7 remove-out-of-scope")

    println("PASS HMAServiceDataHolder filter stats reset regression test")
}
''', encoding='utf-8')

cache = Path.home() / '.gradle/caches/modules-2/files-2.1'
compiler = sorted((cache / 'org.jetbrains.kotlin/kotlin-compiler-embeddable').rglob('kotlin-compiler-embeddable-*.jar'))[-1]
stdlib = sorted((cache / 'org.jetbrains.kotlin/kotlin-stdlib').rglob('kotlin-stdlib-*.jar'))[-1]
deps = [compiler, stdlib]
for rel in ['org.jetbrains.kotlin/kotlin-script-runtime', 'org.jetbrains.kotlin/kotlin-reflect',
            'org.jetbrains/annotations', 'org.jetbrains.kotlinx/kotlinx-coroutines-core-jvm']:
    candidates = sorted((cache / rel).rglob('*.jar'))
    if candidates:
        deps.append(candidates[-1])

java = shutil.which('java') or str(Path(os.environ['JAVA_HOME']) / 'bin/java.exe')
classes = fixture / 'classes'
subprocess.run([
    java, '-cp', os.pathsep.join(map(str, deps)),
    'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler', '-no-stdlib', '-no-reflect',
    '-classpath', str(stdlib), '-d', str(classes),
    str(collection_utils), str(stubs), str(fast_index), str(data_holder), str(main),
], check=True)
subprocess.run([
    java, '-cp', os.pathsep.join(map(str, [classes, stdlib])),
    'org.frknkrc44.hma_oss.zygote.service.MainKt',
], check=True)
print('Fixture retained:', fixture)
