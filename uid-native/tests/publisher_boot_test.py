"""Execute the production Kotlin publisher with Android service stubs and a manual clock.

Only /proc/boot_id is remapped to a host fixture; publisher logic is compiled unchanged.
Covers HMA_UID_4, mode overrides, by_pkg & isolated mappings, media_scope independent publication,
and Tosya coexistence status reporting.
"""
from pathlib import Path
import os
import shutil
import subprocess
import time

source = Path(__file__).resolve().parents[2]
root = source.parent
fixture = root / 'evidence' / ('publisher-boot-' + str(time.time_ns()))
fixture.mkdir(parents=True)
boot = fixture / 'boot_id'
boot.write_text('boot-current\n', encoding='utf-8')
publisher = source / 'zygote/src/main/java/org/frknkrc44/hma_oss/zygote/service/UidPolicyPublisher.kt'
host_source = publisher.read_text(encoding='utf-8').replace(
    'File("/proc/sys/kernel/random/boot_id")', 'File("' + boot.as_posix() + '")')
(fixture / 'UidPolicyPublisher.kt').write_text(host_source, encoding='utf-8')
stubs = {
    'AppInfo.kt': '''package android.content.pm
class ApplicationInfo(val uid: Int, val packageName: String, val flags: Int = 0) {
    companion object { const val FLAG_SYSTEM = 1; const val FLAG_UPDATED_SYSTEM_APP = 128 }
}
''',
    'AndroidOs.kt': '''package android.os
object Process { fun myPid() = 123 }
object SystemProperties {
    var boot = false
    fun getBoolean(key: String, fallback: Boolean): Boolean {
        check(key == "sys.boot_completed"); return boot
    }
}
''',
    'Os.kt': '''package android.system
import java.nio.file.*
object Os {
    fun chmod(path: String, mode: Int) { check(Files.exists(Path.of(path))) }
    fun rename(from: String, to: String) {
        Files.move(Path.of(from), Path.of(to), StandardCopyOption.REPLACE_EXISTING)
    }
}
''',
    'BuildConfig.kt': '''package org.frknkrc44.hma_oss.common
object BuildConfig {
    const val APP_PACKAGE_NAME = "org.frknkrc44.hma_oss"
    const val APP_VERSION_NAME = "boot-test"
}
''',
    'Utils.kt': '''package icu.nullptr.hidemyapplist.common
import org.frknkrc44.hma_oss.zygote.service.Pms
object Constants {
    const val MANAGER_WORK_MODE_UNKNOWN = 0
    const val MANAGER_WORK_MODE_OK = 1
    const val MANAGER_WORK_MODE_NO_HOOKS = 2
    const val MANAGER_WORK_MODE_LOADING = 3
    const val MANAGER_WORK_MODE_CRASHED = 4
    const val UID_FILTER_MODE_AUTO = "auto"
    const val UID_FILTER_MODE_STATIC = "static"
    const val UID_FILTER_MODE_NOTIFY = "notify"
    fun normalizeUidFilterMode(mode: String?): String = when (mode?.lowercase()) {
        UID_FILTER_MODE_STATIC -> UID_FILTER_MODE_STATIC
        UID_FILTER_MODE_NOTIFY -> UID_FILTER_MODE_NOTIFY
        else -> UID_FILTER_MODE_AUTO
    }
    fun normalizeUidFilterModeOverride(mode: String?): String? = when (mode?.lowercase()) {
        UID_FILTER_MODE_AUTO -> UID_FILTER_MODE_AUTO
        UID_FILTER_MODE_STATIC -> UID_FILTER_MODE_STATIC
        UID_FILTER_MODE_NOTIFY -> UID_FILTER_MODE_NOTIFY
        else -> null
    }
}
class Template(val isWhitelist: Boolean, val appList: Set<String>)
class JsonConfig(
    var uidFilterEnabled: Boolean = true,
    var uidFilterRevision: Int = 3,
    var uidFilterMode: String = Constants.UID_FILTER_MODE_AUTO,
    var scope: Map<String, AppConfig> = mapOf("com.example.caller" to AppConfig()),
    var templates: Map<String, Template> = mapOf(),
    var ignoredPackagesForPresets: Set<String> = setOf(),
) {
    class AppConfig(
        var uidFilterForApp: Boolean = true,
        var uidFilterModeOverride: String? = null,
        var useWhitelist: Boolean = false,
        var excludeSystemApps: Boolean = true,
        var extraAppList: List<String> = listOf(),
        var extraOppositeAppList: List<String> = listOf(),
        var applyTemplates: List<String> = listOf(),
        var applyPresets: List<String> = listOf(),
    )
}
typealias AppConfig = JsonConfig.AppConfig
object Utils {
    fun android.content.pm.ApplicationInfo.isSystemApp() = flags and 129 != 0
    fun <T> binderLocalScope(block: () -> T): T = block()
    fun Pms.getInstalledApplicationsCompat(flags: Long, user: Int) = apps.also { calls++ }
}
''',
    'Service.kt': '''package org.frknkrc44.hma_oss.zygote.service
import android.content.pm.ApplicationInfo
import icu.nullptr.hidemyapplist.common.JsonConfig
class Pms {
    var calls = 0
    val apps = listOf(
        ApplicationInfo(10050, "com.example.caller"),
        ApplicationInfo(10051, "com.example.HiddenApp"),
    )
}
class HMAService {
    fun getManagerWorkMode() = 1
    @JvmField var config = JsonConfig()
    fun getConfig() = config
    val pms = Pms()
    var providerReady = false
    var onQuery: (() -> Unit)? = null
    fun shouldHide(caller: String, target: String): Boolean {
        onQuery?.invoke()
        check(providerReady) { "Cannot access system provider: 'settings' before system providers are installed!" }
        return target == "com.example.HiddenApp" ||
            target == "com.removed.TemplatePkg" ||
            target == "com.removed.ExtraPkg"
    }
}
''',
    'Utility.kt': '''package org.frknkrc44.hma_oss.zygote.util
object UserManagerUtils { val userIds = intArrayOf(0) }
object ActivityManagerUtils { fun forceStopPackage(name: String, user: Int) {} }
object ServiceUtils { fun <T> binderLocalScope(block: () -> T): T = block() }
object TosyaDetector {
    @JvmField var loaded = false
    fun isLoaded(forceRefresh: Boolean = false) = loaded
}
object Logcat {
    var failures = 0
    fun logE(tag: String, cause: Throwable, message: () -> String) { failures++ }
    fun logI(tag: String, message: () -> String) {}
}
''',
    'Main.kt': '''import org.frknkrc44.hma_oss.zygote.service.*
import org.frknkrc44.hma_oss.zygote.util.TosyaDetector
import org.frknkrc44.hma_oss.zygote.util.Logcat
import icu.nullptr.hidemyapplist.common.AppConfig
import icu.nullptr.hidemyapplist.common.Constants
import icu.nullptr.hidemyapplist.common.JsonConfig
import android.os.SystemProperties
import java.io.File
import java.util.concurrent.*

class Manual : ScheduledThreadPoolExecutor(1) {
    var now = 0L
    val jobs = mutableListOf<Work>()
    class Work(run: Runnable, val due: Long) : FutureTask<Unit>(run, Unit), ScheduledFuture<Unit> {
        override fun getDelay(unit: TimeUnit) = unit.convert(due, TimeUnit.MILLISECONDS)
        override fun compareTo(other: Delayed) = due.compareTo((other as Work).due)
    }
    override fun schedule(command: Runnable, delay: Long, unit: TimeUnit): ScheduledFuture<*> =
        Work(command, now + unit.toMillis(delay)).also { jobs.add(it) }
    fun step() {
        val job = jobs.minBy { it.due }; jobs.remove(job); now = job.due
        job.run(); if (!job.isCancelled) job.get()
    }
    fun drain() {
        var count = 0
        while (jobs.isNotEmpty()) { check(++count < 20); step() }
    }
}
fun main(args: Array<String>) {
    val base = File(args.single())
    fun scenario(name: String, enabled: Boolean = true, run: (HMAService, Manual, UidPolicyPublisher, File, File) -> Unit) {
        SystemProperties.boot = false
        TosyaDetector.loaded = false
        val service = HMAService().also { it.config.uidFilterEnabled = enabled }
        val clock = Manual()
        val rootDir = File(base, name)
        val uidDir = File(rootDir, "uid_scope")
        val mediaDir = File(rootDir, "media_scope")
        val publisher = UidPolicyPublisher(service, uidDir, clock, mediaDir)
        run(service, clock, publisher, uidDir, mediaDir)
        println("PASS $name")
    }
    scenario("saved-on-waits-and-recovers-v4-and-media") { s, c, p, uidDir, mediaDir ->
        p.schedule(); c.step()
        check(p.status == "WAITING_BOOT" && s.pms.calls == 0)
        repeat(3) { c.step(); check(s.pms.calls == 0) }
        SystemProperties.boot = true; s.providerReady = true; c.drain()
        check(p.status == "READY 1" && p.effectiveStatus() == "READY 1")
        val active = File(uidDir, "active").readText().trim().split(' ')
        check(active[0] == "boot-current")
        val expected = "HMA_UID_4\\n10050\\nauto\\n10051\\n"
        check(File(uidDir, active[1] + "/10050").readText() == expected)
        check(File(uidDir, active[1] + "/by_pkg/0/com.example.caller").readText() == expected)
        // Isolated mapping write & clear
        p.updateIsolatedProcessMapping(99012, "com.example.caller")
        check(File(uidDir, "isolated/99012").readText() == "boot-current ${active[1]} 10050\\n")
        p.updateIsolatedProcessMapping(99012, "com.example.other")
        check(!File(uidDir, "isolated/99012").exists())
        // Media scope published with lowercased hidden package names
        val mActive = File(mediaDir, "active").readText().trim().split(' ')
        check(mActive[0] == "boot-current")
        check(File(mediaDir, mActive[1] + "/rules.txt").readText() == "HMA_MEDIA_1\\n10050 com.example.hiddenapp\\n")
    }
    scenario("tosya-coexistence-status-and-diagnose") { s, c, p, _, _ ->
        SystemProperties.boot = true; s.providerReady = true
        p.schedule(); c.drain()
        check(p.effectiveStatus() == "READY 1")
        check(p.diagnosePackage("com.example.caller") == "ACTIVE")
        TosyaDetector.loaded = true
        check(p.effectiveStatus() == "TOSYA_ACTIVE")
        check(p.diagnosePackage("com.example.caller") == "TOSYA_ACTIVE")
        s.config = JsonConfig(uidFilterEnabled = true, uidFilterMode = Constants.UID_FILTER_MODE_STATIC)
        p.schedule(); c.drain()
        check(p.effectiveStatus() == "READY 1")
        check(p.diagnosePackage("com.example.caller") == "ACTIVE")
        s.config = JsonConfig(uidFilterEnabled = false)
        p.schedule(); c.drain()
        check(p.effectiveStatus() == "OFF_TOSYA")
        check(p.diagnosePackage("com.example.caller") == "TOSYA_ACTIVE")
    }
    scenario("uid-off-still-publishes-media-scope-after-boot", false) { s, c, p, uidDir, mediaDir ->
        p.schedule(); c.step()
        check(p.status == "OFF" && s.pms.calls == 0)
        check(File(uidDir, "active").readText() == "OFF\\n")
        SystemProperties.boot = true; s.providerReady = true; c.drain()
        check(p.status == "OFF")
        check(File(uidDir, "active").readText() == "OFF\\n")
        val mActive = File(mediaDir, "active").readText().trim().split(' ')
        check(mActive[0] == "boot-current")
        check(File(mediaDir, mActive[1] + "/rules.txt").readText() == "HMA_MEDIA_1\\n10050 com.example.hiddenapp\\n")
    }
    scenario("per-app-mode-override") { s, c, p, uidDir, _ ->
        SystemProperties.boot = true; s.providerReady = true
        s.config = JsonConfig(
            uidFilterEnabled = true,
            uidFilterMode = Constants.UID_FILTER_MODE_AUTO,
            scope = mapOf("com.example.caller" to AppConfig(uidFilterModeOverride = Constants.UID_FILTER_MODE_NOTIFY)),
        )
        p.schedule(); c.drain()
        val active = File(uidDir, "active").readText().trim().split(' ')
        check(File(uidDir, active[1] + "/10050").readText() == "HMA_UID_4\\n10050\\nnotify\\n10051\\n")
    }
    scenario("late-settings-provider-retries") { s, c, p, _, _ ->
        SystemProperties.boot = true
        p.schedule(); c.step()
        check(p.status.startsWith("RETRYING 1/3: ERROR IllegalStateException:"))
        s.providerReady = true; c.drain(); check(p.status == "READY 1")
    }
    scenario("persistent-error-bounded-and-explained") { s, c, p, _, _ ->
        SystemProperties.boot = true
        p.schedule(); val initialFailures = Logcat.failures; c.drain()
        check(Logcat.failures - initialFailures == 4)
        check(p.status.startsWith("ERROR IllegalStateException: Cannot access system provider"))
        check(c.now == 14000L)
        s.providerReady = true; p.schedule(); c.drain(); check(p.status == "READY 1")
    }
    scenario("uninstalled-configured-hidden-in-media-scope") { s, c, p, _, mediaDir ->
        SystemProperties.boot = true; s.providerReady = true
        s.config = JsonConfig(
            uidFilterEnabled = true,
            scope = mapOf(
                "com.example.caller" to AppConfig(
                    extraAppList = listOf("com.removed.ExtraPkg", "com.removed.VisiblePkg", " "),
                    extraOppositeAppList = listOf("com.example.caller"),
                    applyTemplates = listOf("tpl"),
                ),
            ),
            templates = mapOf(
                "tpl" to icu.nullptr.hidemyapplist.common.Template(
                    isWhitelist = false,
                    appList = setOf("com.removed.TemplatePkg", "com.removed.NotHidden"),
                ),
            ),
        )
        p.schedule(); c.drain()
        val mActive = File(mediaDir, "active").readText().trim().split(' ')
        check(mActive[0] == "boot-current")
        val rules = File(mediaDir, mActive[1] + "/rules.txt").readText()
        check(rules == "HMA_MEDIA_1\\n10050 com.example.hiddenapp com.removed.extrapkg com.removed.templatepkg\\n") {
            "Unexpected media rules: $rules"
        }
    }
    println("PASS all publisher HMA_UID_4 + Tosya + isolated + media_scope scenarios")
}
''',
}
for name, text in stubs.items():
    (fixture / name).write_text(text, encoding='utf-8')
cache = Path.home() / '.gradle/caches/modules-2/files-2.1'
compiler = sorted((cache / 'org.jetbrains.kotlin/kotlin-compiler-embeddable').rglob('kotlin-compiler-embeddable-*.jar'))[-1]
stdlib = sorted((cache / 'org.jetbrains.kotlin/kotlin-stdlib').rglob('kotlin-stdlib-*.jar'))[-1]
dependencies = [compiler, stdlib]
for relative in ['org.jetbrains.kotlin/kotlin-script-runtime', 'org.jetbrains.kotlin/kotlin-reflect',
                 'org.jetbrains/annotations', 'org.jetbrains.kotlinx/kotlinx-coroutines-core-jvm']:
    candidates = sorted((cache / relative).rglob('*.jar'))
    if candidates:
        dependencies.append(candidates[-1])
java = shutil.which('java') or str(Path(os.environ['JAVA_HOME']) / 'bin/java.exe')
output = fixture / 'classes'
subprocess.run([java, '-cp', os.pathsep.join(map(str, dependencies)),
    'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler', '-no-stdlib', '-no-reflect',
    '-classpath', str(stdlib), '-d', str(output), *map(str, fixture.glob('*.kt'))], check=True)
subprocess.run([java, '-cp', os.pathsep.join(map(str, [output, stdlib])), 'MainKt', str(fixture)], check=True)
print('Fixture retained:', fixture)
