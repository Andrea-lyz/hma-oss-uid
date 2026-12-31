"""Run the production decoupled UID permission visibility policy on the host JVM."""
from pathlib import Path
import os
import shutil
import subprocess
import time

source = Path(__file__).resolve().parents[2]
fixture = source.parent / 'evidence' / ('uid-permission-' + str(time.time_ns()))
fixture.mkdir(parents=True)
policy = source / 'zygote/src/main/java/org/frknkrc44/hma_oss/zygote/hook/UidPermissionVisibility.kt'
main = fixture / 'Main.kt'
main.write_text('''package org.frknkrc44.hma_oss.zygote.hook
fun main() {
    var visibleCalls = 0
    var scopeCalls = 0
    fun deny(caller: Int = 10001, target: Int? = 10002,
             visible: Boolean = false, scoped: Boolean = true): Boolean =
        UidPermissionVisibility.shouldDeny(caller, target,
            { visibleCalls++; visible }, { scopeCalls++; scoped })
    check(deny())
    check(!deny(visible = true))
    check(!deny(scoped = false))
    check(!deny(target = 10001))
    check(!deny(target = null))
    check(!deny(caller = 1000))
    check(!deny(target = 1000))
    check(!deny(target = 110002))
    check(deny(caller = 110001, target = 110002))
    // Short-circuit: unscoped caller should never invoke expensive getPackagesForUid lookup.
    val visibleBefore = visibleCalls
    check(!deny(scoped = false, visible = false))
    check(visibleCalls == visibleBefore)
    println("PASS decoupled UID permission visibility scenarios (host JVM)")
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
subprocess.run([java, '-cp', os.pathsep.join(map(str, deps)),
    'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler', '-no-stdlib', '-no-reflect',
    '-classpath', str(stdlib), '-d', str(classes), str(policy), str(main)], check=True)
subprocess.run([java, '-cp', os.pathsep.join(map(str, [classes, stdlib])),
    'org.frknkrc44.hma_oss.zygote.hook.MainKt'], check=True)
