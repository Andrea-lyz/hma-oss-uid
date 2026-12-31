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

    // notified_non_accessibility_category_services format
    val extHidden = setOf(
        "com.omarea.vtools",
        "com.microsoft.appmanager",
        "com.sina.weibo",
        "com.salt.music",
        "com.spotify.music",
        "com.quark.browser",
        "com.levelinfinite.sgameGlobal",
    )
    val extPred: (String) -> Boolean = { it in extHidden }
    val nonA11y = SettingsFilterUtils.filterColonSeparatedComponents(
        "com.omarea.vtools/.AccessibilitySceneMode", extPred)
    check(nonA11y.changed && nonA11y.value == "")

    // QS tiles (sysui_qs_tiles / oplus_sysui_qs_tiles)
    val tiles = SettingsFilterUtils.filterQsTiles(
        "wifi,bt,innerFake_media,custom(com.microsoft.appmanager/.quicksettings.WindowsLinkTileService),custom(com.coloros.oshare/com.oplus.oshare.OshareTileService),location",
        extPred)
    check(tiles.changed && tiles.value == "wifi,bt,innerFake_media,custom(com.coloros.oshare/com.oplus.oshare.OshareTileService),location")
    val tilesUnchanged = SettingsFilterUtils.filterQsTiles(
        "wifi,custom(com.coloros.oshare/com.oplus.oshare.OshareTileService)", extPred)
    check(!tilesUnchanged.changed && tilesUnchanged.value == "wifi,custom(com.coloros.oshare/com.oplus.oshare.OshareTileService)")

    // Media button receiver (multi-entry ColorOS format + single-entry format)
    val mbrMulti = SettingsFilterUtils.filterMediaButtonReceiver(
        "com.salt.music/com.salt.music.service.MediaButtonIntentReceiver,0,1-com.aspiro.tidal/com.aspiro.wamp.player.ExtendedMediaButtonReceiver,0,1-com.spotify.music/com.spotify.mediasession.mediasession,0,1",
        extPred)
    check(mbrMulti.changed && mbrMulti.value == "com.aspiro.tidal/com.aspiro.wamp.player.ExtendedMediaButtonReceiver,0,1")
    val mbrSingle = SettingsFilterUtils.filterMediaButtonReceiver(
        "com.salt.music/com.salt.music.service.MediaButtonIntentReceiver,0,1", extPred)
    check(mbrSingle.changed && mbrSingle.value == "")
    val mbrVisible = SettingsFilterUtils.filterMediaButtonReceiver(
        "com.aspiro.tidal/com.aspiro.wamp.player.ExtendedMediaButtonReceiver,0,1", extPred)
    check(!mbrVisible.changed && mbrVisible.value == "com.aspiro.tidal/com.aspiro.wamp.player.ExtendedMediaButtonReceiver,0,1")

    // Delimited packages: comma (with/without trailing comma), semicolon, colon, #hash, :state
    val frozen = SettingsFilterUtils.filterDelimitedPackages(
        "com.eg.android.AlipayGphone,com.tencent.mm,com.sina.weibo,", ',', extPred)
    check(frozen.changed && frozen.value == "com.eg.android.AlipayGphone,com.tencent.mm,")
    val blockedOnly = SettingsFilterUtils.filterDelimitedPackages("com.sina.weibo", ',', extPred)
    check(blockedOnly.changed && blockedOnly.value == "")
    val semi = SettingsFilterUtils.filterDelimitedPackages(
        "com.coloros.backuprestore;com.sina.weibo;com.heytap.music", ';', extPred)
    check(semi.changed && semi.value == "com.coloros.backuprestore;com.heytap.music")
    val colon = SettingsFilterUtils.filterDelimitedPackages(
        "com.visible.a:com.sina.weibo:com.visible.b", ':', extPred)
    check(colon.changed && colon.value == "com.visible.a:com.visible.b")
    val hashes = SettingsFilterUtils.filterDelimitedPackages(
        "com.quark.browser#BBE2FF,com.visible.app#112233", ',', extPred)
    check(hashes.changed && hashes.value == "com.visible.app#112233")
    val states = SettingsFilterUtils.filterDelimitedPackages(
        "com.levelinfinite.sgameGlobal:1,com.visible.game:0", ',', extPred)
    check(states.changed && states.value == "com.visible.game:0")
    val unchangedDelim = SettingsFilterUtils.filterDelimitedPackages("com.visible.a,com.visible.b", ',', extPred)
    check(!unchangedDelim.changed && unchangedDelim.value == "com.visible.a,com.visible.b")

    // Single package
    val singleHidden = SettingsFilterUtils.filterSinglePackage("com.sina.weibo", extPred)
    check(singleHidden.changed && singleHidden.value == "")
    val singleVis = SettingsFilterUtils.filterSinglePackage("com.visible.a", extPred)
    check(!singleVis.changed && singleVis.value == "com.visible.a")

    // Generic key name matching (whitelist-safe: checks only hiddenPackages set)
    val genericHidden = setOf(
        "tv.danmaku.bili",
        "com.kugou.android",
        "com.heytap.speechassist",
        "com.coloros.filemanager",
        "com.oplus.dmp",
        "com.hidden.a11y",
        "com.ss.android.ugc.aweme",
        "com.xingin.xhs",
        "com.sina.weibo",
        "com.microsoft.appmanager",
        "com.probe.hidden",
    )
    check(SettingsFilterUtils.keyMatchesHiddenPackage("tv.danmaku.bili_volume", genericHidden))
    check(SettingsFilterUtils.keyMatchesHiddenPackage("com.kugou.android_volume", genericHidden))
    check(SettingsFilterUtils.keyMatchesHiddenPackage("com.heytap.speechassist.claw.purchased", genericHidden))
    check(SettingsFilterUtils.keyMatchesHiddenPackage("com.coloros.filemanager.sceneservice.ability.appswitch", genericHidden))
    check(SettingsFilterUtils.keyMatchesHiddenPackage("com.oplus.dmp.aiask.disable", genericHidden))
    check(SettingsFilterUtils.keyMatchesHiddenPackage("SLA_STATE_com.hidden.a11y", genericHidden))
    check(SettingsFilterUtils.keyMatchesHiddenPackage("oplus_games_com.hidden.a11y~switch", genericHidden))
    check(!SettingsFilterUtils.keyMatchesHiddenPackage("oplus.radio.smart5g_apk_cfg", genericHidden))
    check(!SettingsFilterUtils.keyMatchesHiddenPackage("android_id", genericHidden))
    check(!SettingsFilterUtils.keyMatchesHiddenPackage("com.visible.app_volume", genericHidden))
    check(!SettingsFilterUtils.keyMatchesHiddenPackage("1.0", genericHidden))

    // Generic JSON string array
    val statsJson = SettingsFilterUtils.sanitizeGenericValue(
        """{"packageNames":["com.xunmeng.pinduoduo","com.ss.android.ugc.aweme","com.ss.android.ugc.aweme.lite","tv.danmaku.bili"]}""",
        genericHidden,
    )
    check(statsJson.changed && statsJson.value == """{"packageNames":["com.xunmeng.pinduoduo","com.ss.android.ugc.aweme.lite"]}""")

    val trackJson = SettingsFilterUtils.sanitizeGenericValue(
        """{ "policy_list": ["com.tencent.mm","com.ss.android.ugc.aweme","com.taobao.taobao"] }""",
        genericHidden,
    )
    check(trackJson.changed && trackJson.value == """{"policy_list":["com.tencent.mm","com.taobao.taobao"]}""")

    // Generic JSON object array
    val callkitJson = SettingsFilterUtils.sanitizeGenericValue(
        """{"data":[{"sign":"AAA","package":"com.tal100.yach","isCheckSign":1},{"sign":"BBB","package":"com.heytap.speechassist","isCheckSign":1},{"sign":"CCC","package":"com.ss.android.ugc.aweme","isCheckSign":1}]}""",
        genericHidden,
    )
    check(callkitJson.changed && callkitJson.value == """{"data":[{"sign":"AAA","package":"com.tal100.yach","isCheckSign":1}]}""")

    // Single-app JSON object collapses to ""
    val fpQlJson = SettingsFilterUtils.sanitizeGenericValue(
        """{"packageName":"com.heytap.speechassist","title":"","className":"com.heytap.speechassist.launcher.SpeechAssistMainActivity","position":2}""",
        genericHidden,
    )
    check(fpQlJson.changed && fpQlJson.value == "")

    // Bracketed non-JSON lists
    val scrollBlack = SettingsFilterUtils.sanitizeGenericValue(
        "[com.baidu.searchbox/com.baidu.searchbox.Tab,com.sina.weibo/com.sina.weibo.Main,tv.danmaku.bili/tv.danmaku.bili.Main]",
        genericHidden,
    )
    check(scrollBlack.changed && scrollBlack.value == "[com.baidu.searchbox/com.baidu.searchbox.Tab]")

    val scrollWhite = SettingsFilterUtils.sanitizeGenericValue(
        "[com.tencent.mm,com.sina.weibo,com.kugou.android,com.eg.android.AlipayGphone]",
        genericHidden,
    )
    check(scrollWhite.changed && scrollWhite.value == "[com.tencent.mm,com.eg.android.AlipayGphone]")

    // Semicolon key=value config
    val smart5g = SettingsFilterUtils.sanitizeGenericValue(
        "ver_num=9;video=com.tencent.qqlive,com.ss.android.ugc.aweme,com.ss.android.ugc.aweme.lite,com.qiyi.video;game=com.visible.game",
        genericHidden,
    )
    check(smart5g.changed && smart5g.value == "ver_num=9;video=com.tencent.qqlive,com.ss.android.ugc.aweme.lite,com.qiyi.video;game=com.visible.game")

    // Dash-separated pkg:flag
    val videoEnduring = SettingsFilterUtils.sanitizeGenericValue(
        "com.ss.android.ugc.aweme:1-com.ss.android.ugc.aweme.lite:1-com.xingin.xhs:1-com.tencent.qqlive:0",
        genericHidden,
    )
    check(videoEnduring.changed && videoEnduring.value == "com.ss.android.ugc.aweme.lite:1-com.tencent.qqlive:0")

    // Comma lists including custom(...) tiles
    val dbgPkgs = SettingsFilterUtils.sanitizeGenericValue(
        "com.probe.appvis,com.probe.hidden,io.github.a13e300.pmssidechannel",
        genericHidden,
    )
    check(dbgPkgs.changed && dbgPkgs.value == "com.probe.appvis,io.github.a13e300.pmssidechannel")

    val capBlack = SettingsFilterUtils.sanitizeGenericValue("tv.danmaku.bili,com.tencent.mm", genericHidden)
    check(capBlack.changed && capBlack.value == "com.tencent.mm")

    val qsAuto = SettingsFilterUtils.sanitizeGenericValue(
        "custom(com.microsoft.appmanager/.quicksettings.WindowsLinkTileService),cell,wallet",
        genericHidden,
    )
    check(qsAuto.changed && qsAuto.value == "cell,wallet")

    // Semicolon component list
    val pinList = SettingsFilterUtils.sanitizeGenericValue(
        "com.google.android.gms/.nearby.sharing.main.MainActivity;com.microsoft.appmanager/.filetransfer.ui.FileTransferActivity",
        genericHidden,
    )
    check(pinList.changed && pinList.value == "com.google.android.gms/.nearby.sharing.main.MainActivity")

    // Unchanged fast-paths
    for (v in listOf("0", "1.0", "com.visible.a,com.visible.b", """{"packageNames":["com.visible.a"]}""")) {
        val r = SettingsFilterUtils.sanitizeGenericValue(v, genericHidden)
        check(!r.changed && r.value == v)
    }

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
