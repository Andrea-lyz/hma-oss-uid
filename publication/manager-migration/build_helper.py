from pathlib import Path
import os, re, subprocess

def _ver_key(p: Path):
    return tuple(int(x) for x in re.findall(r'\d+', p.name))

W=Path(__file__).resolve().parent
JAVA=Path(os.environ['JAVA_HOME'])
SDK=Path(os.environ.get('ANDROID_HOME') or os.environ['ANDROID_SDK_ROOT'])
platforms = sorted((SDK/'platforms').glob('android-*'), key=_ver_key)
jar = next((p/'android.jar' for p in reversed(platforms) if (p/'android.jar').is_file()), None)
if jar is None:
    raise FileNotFoundError(f'No android.jar found under {SDK / "platforms"}')
suffix='.exe' if os.name=='nt' else ''
d8_name='d8.bat' if os.name=='nt' else 'd8'
build_tools = sorted((SDK/'build-tools').iterdir(), key=_ver_key)
d8 = next((p/d8_name for p in reversed(build_tools) if (p/d8_name).is_file()), None)
if d8 is None:
    raise FileNotFoundError(f'No {d8_name} found under {SDK / "build-tools"}')
for name in ('classes','dex'):(W/name).mkdir(exist_ok=True)
env=dict(os.environ,JAVA_HOME=str(JAVA),JAVA_TOOL_OPTIONS='-Dfile.encoding=UTF-8 -Dsun.stdout.encoding=UTF-8 -Dsun.stderr.encoding=UTF-8')
subprocess.run([JAVA/('bin/javac'+suffix),'-encoding','UTF-8','-source','8','-target','8','-cp',jar,'-d',W/'classes',W/'HmaManagerMigration.java'],env=env,check=True)
subprocess.run([d8,'--release','--min-api','29','--lib',jar,'--output',W/'dex',W/'classes/HmaManagerMigration.class'],env=env,check=True)
print(f'Built root installer helper using {jar.parent.name} and build-tools {d8.parent.name}')
