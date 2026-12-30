package org.frknkrc44.hma_oss.zygote.service

import android.os.Process
import android.os.SystemProperties
import android.system.Os
import icu.nullptr.hidemyapplist.common.Constants
import icu.nullptr.hidemyapplist.common.JsonConfig
import icu.nullptr.hidemyapplist.common.Utils.getInstalledApplicationsCompat
import icu.nullptr.hidemyapplist.common.Utils.isSystemApp
import org.frknkrc44.hma_oss.common.BuildConfig
import org.frknkrc44.hma_oss.zygote.util.ActivityManagerUtils
import org.frknkrc44.hma_oss.zygote.util.Logcat.logE
import org.frknkrc44.hma_oss.zygote.util.Logcat.logI
import org.frknkrc44.hma_oss.zygote.util.ServiceUtils.binderLocalScope
import org.frknkrc44.hma_oss.zygote.util.TosyaDetector
import org.frknkrc44.hma_oss.zygote.util.UserManagerUtils
import java.io.File
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/**
 * Publishes bounded, per-caller UID and MediaProvider FUSE snapshots.
 * No UID syscall runs in system_server.
 */
class UidPolicyPublisher(
    private val service: HMAService,
    private val root: File,
    private val executor: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { job ->
        Thread(job, "HMA-UidRules").apply { isDaemon = true }
    },
    private val mediaRoot: File = File(root.parentFile ?: root, "media_scope"),
) {
    private val schedulingLock = Any()
    private val completionLock = Object()
    private var requestVersion = 0L
    private var completedVersion = 0L
    private var scheduled: ScheduledFuture<*>? = null
    private val retryDelaysMs = longArrayOf(1000, 3000, 10000)
    private val publicationLock = Any()

    @Volatile var status = "PENDING"
        private set
    @Volatile private var eligiblePackages: Set<String> = emptySet()
    @Volatile private var diagnosticsByPackage: Map<String, String> = emptyMap()
    @Volatile private var ownerUidByUserAndPkg: Map<Pair<Int, String>, Int> = emptyMap()
    @Volatile private var cachedBootId: String? = null

    val eligiblePackageSet: Set<String> get() = eligiblePackages
    fun getEligiblePackages(): Array<String> = eligiblePackages.toTypedArray()

    /**
     * Packages (and their users) covered by the last published rules. It is intentionally kept
     * after disabling or a failed publication so running filtered processes can still be
     * restarted by [restartTargets].
     */
    @Volatile private var affected: Set<Pair<String, Int>> = emptySet()
    @Volatile private var activeGeneration: String? = null
    @Volatile private var activeMediaGeneration: String? = null
    @Volatile private var publishedSignature: String? = null
    private var forceNext = false
    private val excluded = setOf(
        BuildConfig.APP_PACKAGE_NAME,
        "com.sukisu.ultra",
        "me.weishu.kernelsu",
        "me.bmax.apatch",
        "com.topjohnwu.magisk",
    )

    fun effectiveStatus(): String {
        val current = status
        val tosyaLoaded = TosyaDetector.isLoaded()
        if (!tosyaLoaded) return current
        val mode = Constants.normalizeUidFilterMode(service.getConfig().uidFilterMode)
        return when {
            current == "OFF" -> "OFF_TOSYA"
            current.startsWith("READY ") && mode == Constants.UID_FILTER_MODE_AUTO -> "TOSYA_ACTIVE"
            else -> current
        }
    }

    private fun markVersionFinished(version: Long) {
        val isLatest = synchronized(schedulingLock) { version == requestVersion }
        if (!isLatest) return
        synchronized(completionLock) {
            if (version > completedVersion) completedVersion = version
            completionLock.notifyAll()
        }
    }

    fun schedule(force: Boolean = false) = synchronized(schedulingLock) {
        if (force) forceNext = true
        val version = ++requestVersion
        scheduled?.cancel(false)
        status = "PENDING"
        scheduled = executor.schedule(Runnable { publishWhenReady(version, 0) }, 0, TimeUnit.MILLISECONDS)
    }

    private fun defer(version: Long, failures: Int, delayMs: Long, nextStatus: String) =
        synchronized(schedulingLock) {
            if (version == requestVersion) {
                status = nextStatus
                scheduled = executor.schedule(
                    Runnable { publishWhenReady(version, failures) },
                    delayMs,
                    TimeUnit.MILLISECONDS,
                )
            }
        }

    private fun publishWhenReady(version: Long, failures: Int) {
        if (synchronized(schedulingLock) { version != requestVersion }) return
        val workMode = service.getManagerWorkMode()
        if (workMode == Constants.MANAGER_WORK_MODE_LOADING ||
            workMode == Constants.MANAGER_WORK_MODE_UNKNOWN) {
            // Presets and hooks are still being initialized during system_server startup.
            // Do not publish partial rules; retry until the service finishes loading.
            defer(version, failures, 1000, "PENDING")
            return
        }
        val config = service.getConfig()
        val enabled = config.uidFilterEnabled && config.uidFilterRevision == 3
        val signature = inputSignature(config)
        val forced = synchronized(schedulingLock) {
            val value = forceNext
            forceNext = false
            value
        }
        if (!forced && signature == publishedSignature &&
            ((enabled && status.startsWith("READY ")) || (!enabled && status == "OFF"))) {
            // Configuration did not change; keep the already published rules.
            logI(TAG) { "UID/Media rules unchanged, skip republishing" }
            markVersionFinished(version)
            return
        }
        val bootCompleted = SystemProperties.getBoolean("sys.boot_completed", false)
        if (!bootCompleted) {
            if (!enabled) {
                // Keep UID filter immediately OFF without querying PMS during early boot.
                disableUidOnly(version, clearMedia = config.scope.isEmpty())
                if (config.scope.isNotEmpty()) {
                    // Defer MediaProvider FUSE snapshot until boot completes without altering UID status.
                    synchronized(schedulingLock) {
                        if (version == requestVersion) {
                            scheduled = executor.schedule(
                                Runnable { publishWhenReady(version, failures) },
                                1000,
                                TimeUnit.MILLISECONDS,
                            )
                        }
                    }
                }
                return
            }
            // Settings/WebView providers are not available during early system_server startup.
            // Wait on our own worker; never delay a system boot thread or publish a partial list.
            defer(version, failures, 1000, "WAITING_BOOT")
            markVersionFinished(version)
            return
        }
        val ok = publish(version)
        if (!ok && failures < retryDelaysMs.size) {
            defer(
                version,
                failures + 1,
                retryDelaysMs[failures],
                "RETRYING ${failures + 1}/${retryDelaysMs.size}: $status",
            )
        }
        markVersionFinished(version)
    }

    private fun disableUidOnly(version: Long? = null, clearMedia: Boolean = false) = synchronized(publicationLock) {
        root.mkdirs()
        atomicWrite(File(root, "active"), "OFF\n")
        eligiblePackages = emptySet()
        diagnosticsByPackage = emptyMap()
        ownerUidByUserAndPkg = emptyMap()
        clearIsolatedDir()
        // Keep 'affected' so processes started with the previous rules can still be restarted.
        status = "OFF"
        activeGeneration = null
        if (clearMedia) {
            mediaRoot.mkdirs()
            atomicWrite(File(mediaRoot, "active"), "OFF\n")
            activeMediaGeneration = null
            pruneGenerations(mediaRoot, mediaGenerationPattern, emptySet())
            publishedSignature = null
        }
        synchronized(schedulingLock) { forceNext = false }
        pruneGenerations(root, generationPattern, emptySet())
        if (version != null) markVersionFinished(version)
    }

    fun disableImmediately(version: Long? = null) = synchronized(publicationLock) {
        disableUidOnly(version, clearMedia = false)
        publishedSignature = null
    }

    /**
     * Records or clears an ephemeral isolated-process UID mapping right before Zygote forks it.
     * Ensures recycled isolated UIDs (99000..99999) never inherit a previous app's hidden targets.
     */
    fun updateIsolatedProcessMapping(isolatedUid: Int, ownerPackage: String?) {
        val appId = isolatedUid % 100000
        if (appId !in 90000..99999) return
        val userId = isolatedUid / 100000
        val gen = activeGeneration
        val bootId = cachedBootId
        val ownerUid = if (ownerPackage != null) ownerUidByUserAndPkg[userId to ownerPackage] else null
        runCatching {
            val isolatedDir = File(root, "isolated")
            val target = File(isolatedDir, isolatedUid.toString())
            if (gen == null || bootId == null || ownerUid == null) {
                if (target.exists()) target.delete()
                return
            }
            if (!isolatedDir.exists()) {
                isolatedDir.mkdirs()
                Os.chmod(isolatedDir.path, 0x1ed)
            }
            atomicWrite(target, "$bootId $gen $ownerUid\n")
        }
    }

    private fun clearIsolatedDir() {
        runCatching {
            val isolatedDir = File(root, "isolated")
            isolatedDir.listFiles()?.forEach { it.delete() }
        }
    }

    fun restartTargets(): Int {
        val targets = affected.toList()
        var count = 0
        for ((name, user) in targets) {
            if (name in excluded) continue
            runCatching { binderLocalScope { ActivityManagerUtils.forceStopPackage(name, user) }; count++ }
        }
        logI(TAG) { "Restarted $count UID filter target(s) out of ${targets.size}" }
        return count
    }

    fun diagnosePackage(packageName: String, waitTimeoutMs: Long = 5000L): String {
        val workMode = service.getManagerWorkMode()
        if (workMode != Constants.MANAGER_WORK_MODE_OK) {
            if (workMode == Constants.MANAGER_WORK_MODE_LOADING ||
                workMode == Constants.MANAGER_WORK_MODE_UNKNOWN) {
                return "BACKEND_NOT_READY"
            }
            return "PUBLISHER_ERROR:Manager work mode $workMode"
        }
        val deadline = System.currentTimeMillis() + waitTimeoutMs
        synchronized(completionLock) {
            while (completedVersion < synchronized(schedulingLock) { requestVersion }) {
                val remaining = deadline - System.currentTimeMillis()
                if (remaining <= 0L) break
                runCatching { completionLock.wait(remaining) }
            }
        }
        val targetVersion = synchronized(schedulingLock) { requestVersion }
        val snapshot = service.getConfig()
        val currentStatus = status
        if (packageName !in snapshot.scope) return "HIDE_DISABLED"
        val tosyaLoaded = TosyaDetector.isLoaded()
        if (!snapshot.uidFilterEnabled || snapshot.uidFilterRevision != 3) {
            return if (tosyaLoaded) "TOSYA_ACTIVE" else "GLOBAL_DISABLED"
        }
        if (currentStatus == "WAITING_BOOT") return "WAITING_BOOT"
        if (currentStatus.startsWith("ERROR")) {
            return "PUBLISHER_ERROR:" + currentStatus.removePrefix("ERROR ").trim()
        }
        val appMode = resolveEffectiveMode(snapshot, snapshot.scope[packageName])
        if (packageName in eligiblePackages) {
            return if (tosyaLoaded && appMode == Constants.UID_FILTER_MODE_AUTO) "TOSYA_ACTIVE" else "ACTIVE"
        }
        if (snapshot.scope[packageName]?.uidFilterForApp != true) {
            return if (tosyaLoaded) "TOSYA_ACTIVE" else "APP_DISABLED"
        }
        diagnosticsByPackage[packageName]?.let { return it }
        if (packageName in excluded) return "EXCLUDED_APP"
        return if (synchronized(completionLock) { completedVersion < targetVersion }) {
            "PUBLISHER_PENDING"
        } else {
            "INVALID_UID"
        }
    }

    private fun resolveEffectiveMode(config: JsonConfig, appConfig: JsonConfig.AppConfig?): String {
        val override = Constants.normalizeUidFilterModeOverride(appConfig?.uidFilterModeOverride)
        return override ?: Constants.normalizeUidFilterMode(config.uidFilterMode)
    }

    private fun resolveGroupMode(config: JsonConfig, packages: List<String>): String {
        var resolved = Constants.normalizeUidFilterMode(config.uidFilterMode)
        var bestRank = -1
        for (pkg in packages) {
            val override = Constants.normalizeUidFilterModeOverride(config.scope[pkg]?.uidFilterModeOverride)
                ?: continue
            val rank = when (override) {
                Constants.UID_FILTER_MODE_NOTIFY -> 3
                Constants.UID_FILTER_MODE_STATIC -> 2
                else -> 1
            }
            if (rank > bestRank) {
                bestRank = rank
                resolved = override
            }
        }
        return resolved
    }

    private fun reasonPriority(reason: String): Int = when {
        reason == "ACTIVE" -> 100
        reason.startsWith("OVER_UID_LIMIT:") -> 90
        reason == "NO_HIDDEN_TARGETS" -> 80
        reason == "SHARED_UID_OPT_OUT" -> 70
        reason == "SHARED_UID_SYSTEM" -> 60
        reason == "SYSTEM_APP" -> 50
        reason == "EXCLUDED_APP" -> 40
        reason == "APP_DISABLED" -> 30
        reason == "INVALID_UID" -> 20
        else -> 10
    }

    private fun recordPackageDiagnostic(
        diagnostics: MutableMap<String, String>,
        packageName: String,
        reason: String,
    ) {
        val current = diagnostics[packageName]
        if (current == null || reasonPriority(reason) > reasonPriority(current)) {
            diagnostics[packageName] = reason
        }
    }

    private fun publish(version: Long = 0L): Boolean {
        val startedAt = System.nanoTime()
        try {
            root.mkdirs()
            Os.chmod(root.path, 0x1ed) // 0755, owned by system; no app write access.
            mediaRoot.mkdirs()
            Os.chmod(mediaRoot.path, 0x1ed)

            val snapshot = service.getConfig()
            val uidEnabled = snapshot.uidFilterEnabled && snapshot.uidFilterRevision == 3
            val bootId = File("/proc/sys/kernel/random/boot_id").readText().trim()
            cachedBootId = bootId

            val uidGen = if (uidEnabled) "g${Process.myPid()}_${System.nanoTime()}" else null
            val uidDirectory = uidGen?.let {
                File(root, it).apply {
                    mkdirs()
                    Os.chmod(path, 0x1ed)
                }
            }
            val byPkgRoot = uidDirectory?.let {
                File(it, "by_pkg").apply {
                    mkdirs()
                    Os.chmod(path, 0x1ed)
                }
            }

            var callers = 0
            val publishedPackages = mutableSetOf<String>()
            val newAffected = mutableSetOf<Pair<String, Int>>()
            val diagnostics = mutableMapOf<String, String>()
            val newOwnerUidMap = mutableMapOf<Pair<Int, String>, Int>()
            val mediaLines = mutableListOf<String>()
            val configuredCandidatePkgs = buildSet {
                for (template in snapshot.templates.values) {
                    for (pkg in template.appList) {
                        if (pkg.isNotBlank()) add(pkg)
                    }
                }
                for (appCfg in snapshot.scope.values) {
                    for (pkg in appCfg.extraAppList) {
                        if (pkg.isNotBlank()) add(pkg)
                    }
                    for (pkg in appCfg.extraOppositeAppList) {
                        if (pkg.isNotBlank()) add(pkg)
                    }
                }
            }

            binderLocalScope {
                for (user in UserManagerUtils.userIds) {
                    val apps = service.pms.getInstalledApplicationsCompat(0L, user)
                    val installedPkgs = apps.mapTo(HashSet()) { it.packageName }
                    val userPkgDir = byPkgRoot?.let {
                        File(it, user.toString()).apply {
                            mkdirs()
                            Os.chmod(path, 0x1ed)
                        }
                    }

                    // Record out-of-range / system scoped apps first for accurate diagnostics.
                    if (uidEnabled) {
                        for (app in apps) {
                            val pkg = app.packageName
                            if (pkg !in snapshot.scope) continue
                            if (app.uid % 100000 !in 10000..19999) {
                                val r = when {
                                    pkg in excluded -> "EXCLUDED_APP"
                                    app.isSystemApp() -> "SYSTEM_APP"
                                    else -> "INVALID_UID"
                                }
                                recordPackageDiagnostic(diagnostics, pkg, r)
                            }
                        }
                    }

                    val byUid = apps.filter { it.uid % 100000 in 10000..19999 }
                        .groupBy { it.uid }

                    for ((uid, group) in byUid) {
                        val scopedInGroup = group.filter { it.packageName in snapshot.scope }
                        if (scopedInGroup.isEmpty()) continue

                        // MediaProvider FUSE hiding applies to all non-excluded scoped user apps
                        // even when userspace UID seccomp filtering is OFF or yielded to Tosya.
                        if (group.none { it.isSystemApp() || it.packageName in excluded }) {
                            val groupPkgs = group.mapTo(HashSet()) { it.packageName }
                            val hiddenInstalledPkgs = apps.asSequence()
                                .filter { target ->
                                    target.uid != uid &&
                                        scopedInGroup.any { caller ->
                                            service.shouldHide(caller.packageName, target.packageName)
                                        }
                                }
                                .map { it.packageName }
                            val hiddenUninstalledPkgs = configuredCandidatePkgs.asSequence()
                                .filter { pkg ->
                                    pkg !in installedPkgs &&
                                        pkg !in groupPkgs &&
                                        scopedInGroup.any { caller ->
                                            service.shouldHide(caller.packageName, pkg)
                                        }
                                }
                            val hiddenMediaPkgs = (hiddenInstalledPkgs + hiddenUninstalledPkgs)
                                .map { it.lowercase(Locale.ROOT) }
                                .distinct()
                                .sorted()
                                .toList()
                            if (hiddenMediaPkgs.isNotEmpty()) {
                                mediaLines.add("$uid ${hiddenMediaPkgs.joinToString(" ")}")
                            }
                        }

                        if (!uidEnabled || uidDirectory == null) continue

                        // A shared UID with a system/critical app is never targeted for UID seccomp.
                        if (group.any { it.isSystemApp() || it.packageName in excluded }) {
                            for (app in scopedInGroup) {
                                val r = when {
                                    app.packageName in excluded -> "EXCLUDED_APP"
                                    app.isSystemApp() -> "SYSTEM_APP"
                                    group.any { it.isSystemApp() } -> "SHARED_UID_SYSTEM"
                                    else -> "EXCLUDED_APP"
                                }
                                recordPackageDiagnostic(diagnostics, app.packageName, r)
                            }
                            continue
                        }
                        val configured = scopedInGroup
                            .filter { snapshot.scope[it.packageName]?.uidFilterForApp == true }
                            .map { it.packageName }
                        if (configured.isEmpty()) {
                            scopedInGroup.forEach { recordPackageDiagnostic(diagnostics, it.packageName, "APP_DISABLED") }
                            continue
                        }
                        // Only block shared UID when another hiding-enabled sibling explicitly disabled UID filtering.
                        if (scopedInGroup.any { snapshot.scope[it.packageName]?.uidFilterForApp != true }) {
                            scopedInGroup.forEach { app ->
                                val r = if (snapshot.scope[app.packageName]?.uidFilterForApp == true) {
                                    "SHARED_UID_OPT_OUT"
                                } else {
                                    "APP_DISABLED"
                                }
                                recordPackageDiagnostic(diagnostics, app.packageName, r)
                            }
                            continue
                        }
                        val hidden = byUid.filter { (targetUid, targets) ->
                            targetUid != uid && targets.all { target ->
                                configured.any { caller -> service.shouldHide(caller, target.packageName) }
                            }
                        }.keys.sorted()
                        // Never truncate: partial hiding would silently change the policy.
                        if (hidden.isEmpty()) {
                            configured.forEach { recordPackageDiagnostic(diagnostics, it, "NO_HIDDEN_TARGETS") }
                            continue
                        }
                        val mode = resolveGroupMode(snapshot, configured)
                        val ruleBody = "HMA_UID_4\n${uid}\n${mode}\n" + hidden.joinToString("\n", postfix = "\n")
                        configured.forEach { pkg ->
                            newAffected.add(pkg to user)
                            publishedPackages.add(pkg)
                            newOwnerUidMap[user to pkg] = uid
                            recordPackageDiagnostic(diagnostics, pkg, "ACTIVE")
                            userPkgDir?.let { dir -> atomicWrite(File(dir, pkg), ruleBody) }
                        }
                        atomicWrite(File(uidDirectory, uid.toString()), ruleBody)
                        callers++
                    }
                }
            }

            // Prepare MediaProvider FUSE snapshot atomically.
            val mediaGen = if (mediaLines.isNotEmpty()) "m${Process.myPid()}_${System.nanoTime()}" else null
            if (mediaGen != null) {
                val mediaDir = File(mediaRoot, mediaGen).apply {
                    mkdirs()
                    Os.chmod(path, 0x1ed)
                }
                val content = buildString {
                    append("HMA_MEDIA_1\n")
                    mediaLines.forEach { append(it).append('\n') }
                }
                atomicWrite(File(mediaDir, "rules.txt"), content)
            }

            val pkgCount = publishedPackages.size
            if (uidDirectory != null) {
                atomicWrite(
                    File(uidDirectory, "summary"),
                    "callers=$callers\npackages=$pkgCount\nmode=${Constants.normalizeUidFilterMode(snapshot.uidFilterMode)}\nversion=${BuildConfig.APP_VERSION_NAME}\n",
                )
            }

            synchronized(publicationLock) {
                if (service.getConfig() !== snapshot) {
                    schedule()
                    return true
                }
                if (mediaGen != null) {
                    atomicWrite(File(mediaRoot, "active"), "$bootId $mediaGen\n")
                    val prevMedia = activeMediaGeneration
                    activeMediaGeneration = mediaGen
                    pruneGenerations(mediaRoot, mediaGenerationPattern, setOfNotNull(mediaGen, prevMedia))
                } else {
                    atomicWrite(File(mediaRoot, "active"), "OFF\n")
                    activeMediaGeneration = null
                    pruneGenerations(mediaRoot, mediaGenerationPattern, emptySet())
                }

                if (!uidEnabled || uidGen == null) {
                    atomicWrite(File(root, "active"), "OFF\n")
                    eligiblePackages = emptySet()
                    diagnosticsByPackage = emptyMap()
                    ownerUidByUserAndPkg = emptyMap()
                    clearIsolatedDir()
                    status = "OFF"
                    activeGeneration = null
                    pruneGenerations(root, generationPattern, emptySet())
                } else {
                    atomicWrite(File(root, "active"), "$bootId $uidGen\n")
                    eligiblePackages = publishedPackages.toSet()
                    diagnosticsByPackage = diagnostics.toMap()
                    ownerUidByUserAndPkg = newOwnerUidMap.toMap()
                    affected = newAffected.toSet()
                    status = "READY $pkgCount"
                    val previousGeneration = activeGeneration
                    activeGeneration = uidGen
                    pruneGenerations(root, generationPattern, setOfNotNull(uidGen, previousGeneration))
                }
                publishedSignature = inputSignature(snapshot)
            }
            val elapsedMs = (System.nanoTime() - startedAt) / 1_000_000
            logI(TAG) {
                "Published rules: uidEnabled=$uidEnabled uidPkgs=$pkgCount uidCallers=$callers mediaCallers=${mediaLines.size} (${elapsedMs}ms)"
            }
            return true
        } catch (cause: Throwable) {
            // Disable future UID installations on failure; an old allow/deny list is not substituted.
            runCatching { atomicWrite(File(root, "active"), "OFF\n") }
            eligiblePackages = emptySet()
            diagnosticsByPackage = emptyMap()
            ownerUidByUserAndPkg = emptyMap()
            clearIsolatedDir()
            // Keep 'affected' so processes started with the old rules can still be restarted.
            publishedSignature = null
            activeGeneration = null
            status = "ERROR ${cause.javaClass.simpleName}: ${cause.message.orEmpty().lineSequence().firstOrNull().orEmpty().take(160)}"
            logE(TAG, cause) { "UID/Media policy publication failed; new processes stay unchanged" }
            return false
        }
    }

    /** Digest of the configuration fields that can change published UID or Media rules. */
    private fun inputSignature(config: JsonConfig): String {
        val builder = StringBuilder()
        builder.append(config.uidFilterEnabled).append('|')
            .append(config.uidFilterRevision).append('|')
            .append(Constants.normalizeUidFilterMode(config.uidFilterMode)).append('|')
        config.scope.entries.sortedBy { it.key }.forEach { (pkg, app) ->
            builder.append(pkg).append('=')
                .append(app.uidFilterForApp).append(',')
                .append(Constants.normalizeUidFilterModeOverride(app.uidFilterModeOverride).orEmpty()).append(',')
                .append(app.useWhitelist).append(',')
                .append(app.excludeSystemApps).append(',')
                .append(app.extraAppList.joinToString(",")).append(',')
                .append(app.extraOppositeAppList.joinToString(",")).append(',')
                .append(app.applyTemplates.joinToString(",")).append(',')
                .append(app.applyPresets.joinToString(",")).append(';')
        }
        builder.append('|')
        config.templates.entries.sortedBy { it.key }.forEach { (name, template) ->
            builder.append(name).append('=').append(template.isWhitelist)
                .append(':').append(template.appList.joinToString(",")).append(';')
        }
        builder.append('|')
        config.ignoredPackagesForPresets.sorted().forEach { builder.append(it).append(',') }
        return sha256(builder.toString())
    }

    private fun sha256(text: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
        val out = StringBuilder(digest.size * 2)
        for (byte in digest) {
            val value = byte.toInt() and 0xff
            out.append("0123456789abcdef"[value shr 4])
            out.append("0123456789abcdef"[value and 0x0f])
        }
        return out.toString()
    }

    /** Remove obsolete generation directories, keeping the active one and the previous one. */
    private fun pruneGenerations(dir: File, pattern: Regex, keep: Set<String>) {
        val children = dir.listFiles() ?: return
        var removed = 0
        for (child in children) {
            if (!child.isDirectory) continue
            val name = child.name
            if (name in keep || !pattern.matches(name)) continue
            if (runCatching { child.deleteRecursively() }.getOrDefault(false)) removed++
        }
        if (removed > 0) logI(TAG) { "Pruned $removed obsolete rule generation(s) in ${dir.name}" }
    }

    private fun atomicWrite(file: File, text: String) {
        val next = File(file.parentFile, file.name + ".next")
        next.writeText(text, Charsets.UTF_8)
        Os.chmod(next.path, 0x1a4) // 0644
        Os.rename(next.path, file.path)
    }

    companion object {
        private const val TAG = "UidPolicy"
        private val generationPattern = Regex("g\\d+_\\d+")
        private val mediaGenerationPattern = Regex("m\\d+_\\d+")
    }
}
