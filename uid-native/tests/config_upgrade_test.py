"""Exercise the built configuration serializer across the upstream 94 -> 95 change.

Fixtures remain on disk. Set JAVA_HOME and ANDROID_HOME to the build toolchain.
"""
from pathlib import Path
import os
import subprocess
import time

source = Path(__file__).resolve().parents[2]
fixture = source.parent / 'evidence' / ('config-upgrade-' + str(time.time_ns()))
fixture.mkdir(parents=True)
import re

def version_key(path: Path):
    ver = path.parent.parent.name
    return tuple(int(part) for part in re.findall(r'\d+', ver))

cache_roots = [
    Path(os.environ['GRADLE_USER_HOME']) / 'caches/modules-2/files-2.1'
    for _ in [0] if os.environ.get('GRADLE_USER_HOME')
] + [Path.home() / '.gradle/caches/modules-2/files-2.1']
dependencies = [source / 'common/build/intermediates/compile_library_classes_jar/release/bundleLibCompileToJarRelease/classes.jar']
for group_artifact in ['org.jetbrains.kotlin/kotlin-stdlib',
                       'org.jetbrains.kotlinx/kotlinx-serialization-json-jvm',
                       'org.jetbrains.kotlinx/kotlinx-serialization-core-jvm']:
    found = []
    for root_cache in cache_roots:
        target = root_cache / group_artifact
        if target.exists():
            found.extend(p for p in target.rglob('*.jar') if not p.name.endswith(('-sources.jar', '-javadoc.jar')))
    if not found:
        raise FileNotFoundError(f'Missing gradle dependency jar for {group_artifact} in {cache_roots}')
    dependencies.append(max(found, key=version_key))
platforms = sorted((Path(os.environ['ANDROID_HOME']) / 'platforms').glob('android-*/android.jar'))
dependencies.append(platforms[-1])
java = Path(os.environ['JAVA_HOME']) / 'bin'
suffix = '.exe' if os.name == 'nt' else ''
test = fixture / 'ConfigUpgradeTest.java'
test.write_text('''import icu.nullptr.hidemyapplist.common.Constants;
import icu.nullptr.hidemyapplist.common.JsonConfig;
public class ConfigUpgradeTest {
    static void verify(boolean ok, String label) {
        if (!ok) throw new AssertionError(label);
        System.out.println("PASS " + label);
    }
    public static void main(String[] args) {
        JsonConfig fresh = new JsonConfig();
        verify(fresh.getConfigVersion() == 95, "upstream configuration version 95");
        verify(fresh.getUidFilterEnabled() && fresh.getUidFilterRevision() == 3,
               "fresh configuration defaults ON revision 3");
        verify(Constants.UID_FILTER_MODE_AUTO.equals(fresh.getUidFilterMode()),
               "fresh configuration defaults uidFilterMode to auto");
        JsonConfig missing = JsonConfig.Companion.parse("{}");
        verify(missing.getUidFilterEnabled(), "legacy missing UID fields defaults ON");
        verify(Constants.UID_FILTER_MODE_AUTO.equals(missing.getUidFilterMode()),
               "legacy missing uidFilterMode defaults to auto");
        String previous = "{\\"configVersion\\":94,\\"webViewProtection\\":true,"
            + "\\"ignoreBrandProtections\\":false,\\"uidFilterEnabled\\":true,\\"uidFilterRevision\\":3,"
            + "\\"scope\\":{\\"example.target\\":{\\"extraAppList\\":[\\"example.hidden\\"]}}}";
        JsonConfig migrated = JsonConfig.Companion.parse(previous);
        migrated.setConfigVersion(95);
        migrated.setUidFilterMode(Constants.UID_FILTER_MODE_STATIC);
        migrated.getScope().get("example.target").setUidFilterModeOverride(Constants.UID_FILTER_MODE_NOTIFY);
        JsonConfig saved = JsonConfig.Companion.parse(migrated.toString());
        verify(saved.getUidFilterEnabled() && saved.getUidFilterRevision() == 3,
               "ON survives old fields removal and save/reload");
        verify(Constants.UID_FILTER_MODE_STATIC.equals(saved.getUidFilterMode()),
               "global uidFilterMode survives save/reload");
        verify(Constants.UID_FILTER_MODE_NOTIFY.equals(saved.getScope().get("example.target").getUidFilterModeOverride()),
               "per-app uidFilterModeOverride survives save/reload");
        verify(saved.getScope().get("example.target").getExtraAppList().contains("example.hidden"),
               "target and hidden package rules survive upgrade");
        verify(saved.getScope().get("example.target").getExtraSettings().getSettingsList().isEmpty(),
               "new per-app settings default survives upgrade");
        verify(!saved.toString().contains("webViewProtection")
            && !saved.toString().contains("ignoreBrandProtections"), "retired upstream fields removed");
        JsonConfig off = JsonConfig.Companion.parse(previous.replace("\\"uidFilterEnabled\\":true",
                                                                  "\\"uidFilterEnabled\\":false"));
        off.setConfigVersion(95);
        verify(!JsonConfig.Companion.parse(off.toString()).getUidFilterEnabled(),
               "explicit manual OFF survives upgrade and save/reload");
    }
}
''', encoding='utf-8')
classpath = os.pathsep.join(map(str, dependencies))
subprocess.run([str(java / ('javac' + suffix)), '-cp', classpath, '-d', str(fixture), str(test)], check=True)
subprocess.run([str(java / ('java' + suffix)), '-cp', str(fixture) + os.pathsep + classpath, 'ConfigUpgradeTest'], check=True)
print('Fixture retained:', fixture)
