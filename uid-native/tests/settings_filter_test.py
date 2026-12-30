"""Run production SettingsFilterUtils on the host JVM."""
from pathlib import Path
import os
import shutil
import subprocess
import time

source = Path(__file__).resolve().parents[2]
fixture = source.parent / 'evidence' / ('settings-filter-' + str(time.time_ns()))
fixture.mkdir(parents=True)
utils = source / 'zygote/src/main/java/org/frknkrc44/hma_oss/zygote/util/SettingsFilterUtils.kt'
main = fixture / 'Main.kt'
main.write_text('''package org.frknkrc44.hma_oss.zygote.util
fun main() {
    val hidden = setOf("com.hidden.a11y", "com.hidden.ime", "com.hidden.notif")
    val pred: (String) -> Boolean = { it in hidden }

    // Accessibility services list: strips hidden, keeps visible
    val a11y = SettingsFilterUtils.filterColonSeparatedComponents(
        "com.google.android.marvin.talkback/.TalkBackService:com.hidden.a11y/.Svc", pred)
    check(a11y.changed && a11y.value == "com.google.android.marvin.talkback/.TalkBackService")

    // Accessibility services list: all hidden -> empty
    val a11yAll = SettingsFilterUtils.filterColonSeparatedComponents(
        "com.hidden.a11y/.Svc", pred)
    check(a11yAll.changed && a11yAll.value == "")

    // Unchanged when nothing hidden
    val unchanged = SettingsFilterUtils.filterColonSeparatedComponents(
        "com.visible.one/.Svc:com.visible.two/.Svc", pred)
    check(!unchanged.changed && unchanged.value == "com.visible.one/.Svc:com.visible.two/.Svc")

    // Enabled input methods with ;subtype hashes preserved for visible IMEs
    val imes = SettingsFilterUtils.filterColonSeparatedComponents(
        "com.google.android.inputmethod.latin/.LatinIME;1234;-56:com.hidden.ime/.SecretIme;999", pred)
    check(imes.changed && imes.value == "com.google.android.inputmethod.latin/.LatinIME;1234;-56")

    // Package extraction
    check(SettingsFilterUtils.extractPackageFromEntry("com.hidden.ime/.SecretIme") == "com.hidden.ime")
    check(SettingsFilterUtils.extractPackageFromEntry("com.hidden.ime/.SecretIme;42") == "com.hidden.ime")
    check(SettingsFilterUtils.extractPackageFromEntry("") == null)

    // Subtype history filtering with fallback
    val hist = SettingsFilterUtils.filterSubtypeHistory(
        "com.hidden.ime/.SecretIme;123", "com.google.android.inputmethod.latin/.LatinIME", pred)
    check(hist.changed && hist.value == "com.google.android.inputmethod.latin/.LatinIME;-1")

    println("PASS SettingsFilterUtils host JVM tests")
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
    '-classpath', str(stdlib), '-d', str(classes), str(utils), str(main)], check=True)
subprocess.run([java, '-cp', os.pathsep.join(map(str, [classes, stdlib])),
    'org.frknkrc44.hma_oss.zygote.util.MainKt'], check=True)
