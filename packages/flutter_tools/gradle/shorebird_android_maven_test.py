#!/usr/bin/env python3
"""Exercise Gradle Maven with a resolver double or the signed P2 fixtures."""

import argparse
from functools import partial
import hashlib
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from threading import Thread
import zipfile


GROUP = 'io/flutter'
ENGINE_MODULES = ('flutter_embedding', 'armeabi_v7a', 'arm64_v8a', 'x86_64')
UPSTREAM = '3' * 40
OFFICIAL_VERSION = f'1.0.0-{UPSTREAM}'
GRADLE_FILES = Path(__file__).resolve().parent


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def put(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data, encoding='utf-8')
    return path


def maven_artifact(repo, group, module, version, payload, dependencies=()):
    base = repo / group.replace('.', '/') / module / version / f'{module}-{version}'
    deps = ''.join(
        '<dependency>'
        f'<groupId>{dep_group}</groupId><artifactId>{dep_module}</artifactId>'
        f'<version>{dep_version}</version>'
        '</dependency>'
        for dep_group, dep_module, dep_version in dependencies
    )
    pom = put(Path(f'{base}.pom'), (
        '<project><modelVersion>4.0.0</modelVersion>'
        f'<groupId>{group}</groupId><artifactId>{module}</artifactId><version>{version}</version>'
        f'<dependencies>{deps}</dependencies></project>'
    ))
    jar = Path(f'{base}.jar')
    with zipfile.ZipFile(jar, 'w') as archive:
        archive.writestr(zipfile.ZipInfo('fixture.txt'), payload)
    return pom, jar


def engine_artifact(repo, module, version, payload, dependencies=()):
    return maven_artifact(repo, 'io.flutter', module, version, payload, dependencies)


def sdk_fixture(root, profile, digit, official_url, *, directory=None):
    sdk = root / (directory or f'sdk-{profile}')
    toolchain = digit * 64
    version = f'1.0.0-sb.{toolchain}'
    repository = sdk / 'bin/cache/shorebird/verified-repository'
    approved = []
    for module_base in ENGINE_MODULES:
        module = f'{module_base}_release'
        dependencies = ()
        if module_base == 'flutter_embedding':
            dependencies = (('io.flutter', 'arm64_v8a_release', version),)
        approved.extend(
            engine_artifact(repository, module, version, f'{profile}:{module}', dependencies)
        )

    put(sdk / 'bin/internal/toolchain_security.json', json.dumps({
        'security_profile': profile,
        'toolchain_id': f'sha256:{toolchain}',
    }))
    put(sdk / 'bin/internal/engine.version', '1' * 40)
    put(sdk / 'resolution.json', json.dumps({
        'result': {
            'toolchain_id': f'sha256:{toolchain}',
            'catalog_sha256': '2' * 64,
            'repository_path': str(repository),
            'custom_version': version,
            'upstream_engine_revision': UPSTREAM,
            'official_maven_url': official_url,
        },
        'digests': {str(path): sha256(path) for path in approved},
    }))
    launcher = put(sdk / 'bin/flutter', f'#!{sys.executable}\n' + '''
import hashlib
import json
from pathlib import Path
import sys

sdk = Path(__file__).resolve().parent.parent
if sys.argv[1:] not in (
    ['shorebird-resolve-artifacts', '--android-maven'],
    ['shorebird-resolve-artifacts', '--android-maven', '--offline'],
):
    sys.exit('Unexpected resolver arguments')
with (sdk / 'bin/cache/shorebird/invocations.log').open('a', encoding='utf-8') as log:
    log.write(' '.join(sys.argv[1:]) + '\\n')
fixture = json.loads((sdk / 'resolution.json').read_text(encoding='utf-8'))
for filename, digest in fixture['digests'].items():
    path = Path(filename)
    if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        sys.exit(f'Unverified fixture Maven artifact {path.name}')
print(json.dumps(fixture['result']))
'''.lstrip())
    launcher.chmod(0o755)

    gradle_root = sdk / 'packages/flutter_tools/gradle'
    gradle_root.mkdir(parents=True)
    for filename in ('shorebird_android_maven.gradle', 'resolve_dependencies.gradle.kts', 'aar_init_script.gradle'):
        shutil.copyfile(GRADLE_FILES / filename, gradle_root / filename)

    return sdk, version, approved


def apply_repositories(sdk):
    return (
        f"apply from: file('{sdk}/packages/flutter_tools/gradle/shorebird_android_maven.gradle')\n"
    )


def verify_selected(project, expected):
    selected = project / 'build/selected'
    actual_digests = {path.name: sha256(path) for path in selected.glob('*.jar')}
    expected_digests = {path.name: sha256(path) for path in expected}
    assert actual_digests == expected_digests, (actual_digests, expected_digests)


def configure_consumer(project, sdk, version, decoy, *, mode, official_version=OFFICIAL_VERSION,
                       release_module='flutter_embedding_release', wrong_version=False):
    project_repository = f"maven {{ url = uri('{decoy}') }}" if mode != 'FAIL_ON_PROJECT_REPOS' else ''
    put(project / 'settings.gradle', f'''
dependencyResolutionManagement {{
    repositoriesMode.set(RepositoriesMode.{mode})
    repositories {{
        maven {{ url = uri('{decoy}') }}
    }}
}}
{apply_repositories(sdk)}
include 'plugin'
''')
    put(project / 'plugin/build.gradle', f'''
plugins {{
    id 'java-library'
}}
repositories {{
    {project_repository}
}}
dependencies {{
    api 'io.flutter:flutter_embedding_release:{version}'
}}
''')
    release_version = official_version if wrong_version else version
    put(project / 'build.gradle', f'''
plugins {{
    id 'java-library'
}}
repositories {{
    {project_repository}
}}
dependencies {{
    implementation project(':plugin')
    implementation 'fixture:module:1.0'
    implementation 'fixture:thirdparty:1.0'
    implementation 'io.flutter:flutter_embedding_profile:{official_version}'
    implementation 'io.flutter:{release_module}:{release_version}'
}}
tasks.register('resolveGraph', Sync) {{
    from configurations.runtimeClasspath
    into layout.buildDirectory.dir('selected')
}}
''')


def start_official_server(root, requests):
    class Handler(SimpleHTTPRequestHandler):
        def log_message(self, message, *args):
            requests.append(self.path)

    server = ThreadingHTTPServer(('127.0.0.1', 0), partial(Handler, directory=root))
    Thread(target=server.serve_forever, daemon=True).start()
    return server


def wrapper_runner(root, gradlew, http_requests):
    def run(label, sdk, project, *args, expect=None, allow_cache_recheck=False):
        invocations = sdk / 'bin/cache/shorebird/invocations.log'
        start = len(invocations.read_text().splitlines()) if invocations.exists() else 0
        requests_before = len(http_requests)
        result = subprocess.run(
            [gradlew, '--project-dir', project, '--console=plain', '--stacktrace', *args],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            cwd=project,
            env={key: value for key, value in os.environ.items()
                 if not key.startswith('SHOREBIRD_') and key not in ('FLUTTER_ROOT', 'FLUTTER_ALREADY_LOCKED')},
            check=False,
        )
        log = put(root / f'{label}.log', result.stdout)
        if (expect is None and result.returncode) or (
            expect is not None and (result.returncode == 0 or expect not in result.stdout)
        ):
            raise AssertionError(f'{label} exit {result.returncode}. See {log}.')
        calls = invocations.read_text().splitlines()[start:]
        expected_call = 'shorebird-resolve-artifacts --android-maven'
        if '--offline' in args:
            expected_call += ' --offline'
            assert len(http_requests) == requests_before, f'{label} made HTTP requests'
        # Gradle can invoke the resolver again during configuration when its
        # cache validation finds a changed input.
        assert calls == [expected_call] or (
            (expect is not None or allow_cache_recheck) and calls == [expected_call] * 2
        ), calls
        print(f'{label}: exit {result.returncode}, resolver calls {len(calls)}, {log}', flush=True)
        return result.stdout

    return run


def exercise(root, gradlew):
    http_requests = []
    run = wrapper_runner(root, gradlew, http_requests)
    official_repo = root / 'official'
    with start_official_server(official_repo, http_requests) as server:
        official_url = f'http://127.0.0.1:{server.server_port}/download.flutter.io'
        official_maven = official_repo / 'download.flutter.io'
        canonical, canonical_version, canonical_files = sdk_fixture(root, 'hardened', 'a', official_url)
        diversified, diversified_version, diversified_files = sdk_fixture(
            root, 'hardened-diversified', 'b', official_url
        )
        decoy = root / 'decoy'
        _, thirdparty = maven_artifact(decoy, 'fixture', 'thirdparty', '1.0', 'third-party')
        official_profile = None
        for mode in ('debug', 'profile'):
            modules = (*ENGINE_MODULES, 'x86') if mode == 'debug' else ENGINE_MODULES
            for module in modules:
                _, jar = engine_artifact(official_maven, f'{module}_{mode}', OFFICIAL_VERSION, 'official')
                engine_artifact(decoy, f'{module}_{mode}', OFFICIAL_VERSION, 'decoy')
                if module == 'flutter_embedding' and mode == 'profile':
                    official_profile = jar
        for version in (canonical_version, diversified_version, OFFICIAL_VERSION):
            engine_artifact(decoy, 'flutter_embedding_release', version, 'untrusted release')
            engine_artifact(official_maven, 'flutter_embedding_release', version, 'official decoy release')

        def consumer(sdk, version, files, label, mode, *args):
            project = root / f'consumer-{label}'
            pom, module = maven_artifact(
                decoy, 'fixture', 'module', '1.0', 'AAR POM fixture',
                (('io.flutter', 'flutter_embedding_release', version),),
            )
            configure_consumer(project, sdk, version, decoy, mode=mode)
            run(label, sdk, project, 'resolveGraph', *args)
            engine = [path for path in files if path.name.startswith(('flutter_embedding_', 'arm64_v8a_')) and path.suffix == '.jar']
            verify_selected(project, [official_profile, *engine, thirdparty, module, project / 'plugin/build/libs/plugin.jar'])
            assert version in pom.read_text()
            return project

        project = consumer(
            canonical, canonical_version, canonical_files, 'canonical',
            'PREFER_PROJECT', '--configuration-cache'
        )
        assert any('flutter_embedding_profile' in request for request in http_requests)
        assert all('_release' not in request for request in http_requests)
        run('offline-warm', canonical, project, 'resolveGraph', '--configuration-cache', '--offline')
        output = run('offline-reuse', canonical, project, 'resolveGraph', '--configuration-cache', '--offline')
        assert 'Reusing configuration cache' in output
        selected_jar = next(path for path in canonical_files if path.suffix == '.jar')
        original = selected_jar.read_bytes()
        selected_jar.write_bytes(b'altered')
        run(
            'offline-tampered', canonical, project, 'resolveGraph', '--configuration-cache', '--offline',
            expect='Unverified fixture Maven artifact',
        )
        selected_jar.write_bytes(original)

        # Change the independent fixture oracle to test Gradle's filesystem
        # repository behavior with the same paths and cached configuration.
        # The signed fixture exercises keeping a real pin immutable.
        resolution_file = canonical / 'resolution.json'
        original_resolution = resolution_file.read_text()
        with zipfile.ZipFile(selected_jar, 'w') as archive:
            archive.writestr(zipfile.ZipInfo('fixture.txt'), 'New bytes from the filesystem Maven repository')
        fixture = json.loads(original_resolution)
        fixture['digests'][str(selected_jar)] = sha256(selected_jar)
        put(resolution_file, json.dumps(fixture))
        run(
            'filesystem-repository-warm', canonical, project, 'resolveGraph', '--configuration-cache', '--offline',
            allow_cache_recheck=True,
        )
        assert sha256(project / 'build/selected' / selected_jar.name) == sha256(selected_jar)
        selected_jar.write_bytes(original)
        put(resolution_file, original_resolution)

        consumer(
            diversified, diversified_version, diversified_files, 'diversified',
            'FAIL_ON_PROJECT_REPOS', '--offline'
        )
        consumer(
            canonical, canonical_version, canonical_files, 'settings-preferred',
            'PREFER_SETTINGS', '--offline'
        )
        configure_consumer(project, canonical, canonical_version, decoy, mode='PREFER_PROJECT', wrong_version=True)
        run(
            'unexpected-release-version', canonical, project, 'resolveGraph', '--offline',
            expect=f'flutter_embedding_release:{OFFICIAL_VERSION}',
        )
        unapproved = 'riscv64_release'
        engine_artifact(decoy, unapproved, canonical_version, 'unapproved project decoy')
        engine_artifact(official_maven, unapproved, canonical_version, 'unapproved official decoy')
        configure_consumer(
            project, canonical, canonical_version, decoy, mode='PREFER_PROJECT', release_module=unapproved,
        )
        run(
            'unknown-release-module', canonical, project, 'resolveGraph', '--offline',
            expect=f'Unapproved Flutter Maven coordinate io.flutter:{unapproved}:{canonical_version}',
        )
        selected_jar.unlink()
        run(
            'missing-release', canonical, project, 'resolveGraph', '--offline',
            expect='Unverified fixture Maven artifact',
        )
        selected_jar.write_bytes(original)

        precache = root / 'precache'
        gradle_root = canonical / 'packages/flutter_tools/gradle'
        put(precache / 'settings.gradle', apply_repositories(canonical))
        put(precache / 'build.gradle', f"apply from: file('{gradle_root}/resolve_dependencies.gradle.kts')\n")
        run('precache', canonical, precache, f'-Pflutter-root={canonical}', 'resolveDependencies')
        run('precache-offline', canonical, precache, f'-Pflutter-root={canonical}', 'resolveDependencies', '--offline')

        publisher = root / 'aar-plugin'
        put(publisher / 'settings.gradle', 'rootProject.name = "fixture-plugin"\n')
        put(publisher / 'build.gradle', '''
plugins {
    id 'java-library'
}
class FixturePublishing {
    List singleVariants = ['fixture']
}
class FixtureAndroid {
    List libraryVariants = []
    FixturePublishing publishing = new FixturePublishing()
}
ext.android = new FixtureAndroid()
group = 'fixture'
version = '1.0-SNAPSHOT'
tasks.register('resolveGraph', Sync) {
    from configurations.compileClasspath
    into layout.buildDirectory.dir('selected')
}
''')
        run(
            'aar-plugin', canonical, publisher, f'-I{gradle_root}/aar_init_script.gradle',
            f'-Pflutter-root={canonical}', f'-Poutput-dir={publisher / "build"}', '-Pis-plugin=true',
            'resolveGraph', '--offline',
        )
        verify_selected(publisher, [path for path in canonical_files if path.name == f'flutter_embedding_release-{canonical_version}.jar'])

        module_publisher = root / 'aar-module'
        put(module_publisher / 'settings.gradle', "rootProject.name = 'fixture-module'\ninclude 'flutter'\n")
        put(module_publisher / 'flutter/build.gradle', '''
plugins {
    id 'java-library'
}
class FixturePublishing {
    List singleVariants = ['fixture']
}
class FixtureAndroid {
    List libraryVariants = []
    FixturePublishing publishing = new FixturePublishing()
}
ext.android = new FixtureAndroid()
group = 'fixture'
version = '1.0-SNAPSHOT'
dependencies {
    api "io.flutter:flutter_embedding_release:${gradle.ext.shorebirdAndroidMaven.releaseVersion}"
}
''')
        run(
            'aar-publication', canonical, module_publisher, f'-I{gradle_root}/aar_init_script.gradle',
            f'-Pflutter-root={canonical}', f'-Poutput-dir={module_publisher / "build"}', '-Pis-plugin=false',
            'assembleAarJava', '--offline',
        )
        pom = next((module_publisher / 'build/outputs/repo').rglob('*.pom'))
        assert f'<version>{canonical_version}</version>' in pom.read_text(), pom


def signed_sdk(sdk, overlays, resolver, custom_url, official_url):
    # Dispatch the actual Flutter tool source with the available host Dart.
    # The separate launcher fixtures verify bootstrap before a Dart process.
    shutil.copytree(overlays, sdk)
    engine = (sdk / 'bin/internal/engine.version').read_text()
    put(sdk / 'bin/cache/engine.stamp', engine)
    put(sdk / 'bin/cache/engine.realm', '')
    (sdk / 'bin/cache/shorebird').mkdir()
    pkg = sdk / 'packages/flutter_tools/gradle'
    pkg.mkdir(parents=True)
    for filename in ('shorebird_android_maven.gradle', 'resolve_dependencies.gradle.kts', 'aar_init_script.gradle'):
        shutil.copyfile(GRADLE_FILES / filename, pkg / filename)

    launcher = put(sdk / 'bin/flutter', f'#!{sys.executable}\n' + f'''
import json
import os
from pathlib import Path
import subprocess
import sys

sdk = Path(__file__).resolve().parent.parent
with (sdk / 'bin/cache/shorebird/invocations.log').open('a', encoding='utf-8') as log:
    log.write(' '.join(sys.argv[1:]) + '\\n')
environment = {{
    **os.environ,
    'FLUTTER_ROOT': str(sdk),
    'SHOREBIRD_ORIGIN_MODE': 'split',
    'SHOREBIRD_ARTIFACT_BASE_URL': {custom_url!r},
    'FLUTTER_STORAGE_BASE_URL': {official_url!r},
}}
process = subprocess.run({resolver!r} + sys.argv[1:], env=environment, stdout=subprocess.PIPE)
if process.returncode == 0:
    json.loads(process.stdout)
    (sdk / 'last-resolution.json').write_bytes(process.stdout)
sys.stdout.buffer.write(process.stdout)
sys.exit(process.returncode)
'''.lstrip())
    launcher.chmod(0o755)
    return sdk


def exercise_signed(root, gradlew, fixtures, dart):
    source = GRADLE_FILES.parent
    resolver = [str(dart), str(source / 'bin/flutter_tools.dart')]
    manifest = json.loads((fixtures / 'fixtures.json').read_text())
    store = root / 'store'
    official = root / 'official'
    shutil.copytree(fixtures / 'store', store)
    shutil.copytree(fixtures / 'official', official)
    custom_requests = []
    official_requests = []
    decoy = root / 'decoy'
    _, thirdparty = maven_artifact(decoy, 'fixture', 'thirdparty', '1.0', 'third-party')
    with (
        start_official_server(store, custom_requests) as custom_server,
        start_official_server(official, official_requests) as official_server,
    ):
        custom_url = f'http://127.0.0.1:{custom_server.server_port}'
        official_url = f'http://127.0.0.1:{official_server.server_port}'
        run = wrapper_runner(root, gradlew, official_requests)
        for profile, selected in manifest['distributions'].items():
            version = selected['custom_version']
            upstream = '1.0.0-' + selected['upstream_engine_revision']
            upstream_embedding = official / 'download.flutter.io' / GROUP / 'flutter_embedding_profile' / upstream
            sdk = signed_sdk(
                root / f'sdk-{profile}', fixtures / selected['distribution_path'],
                resolver, custom_url, official_url,
            )
            payload = store / Path(selected['store_path']).relative_to('store')
            expected_repo = payload / 'download.flutter.io'
            approved_files = sorted(expected_repo.rglob('*.*'))
            approved_files = [path for path in approved_files if path.is_file()]
            assert len(approved_files) == 8, approved_files
            approved_jars = [path for path in approved_files if path.suffix == '.jar']
            engine_artifact(decoy, 'flutter_embedding_release', version, 'decoy')
            engine_artifact(official / 'download.flutter.io', 'flutter_embedding_release', version, 'official decoy')
            _, module = maven_artifact(
                decoy, 'fixture', 'module', '1.0', 'AAR POM from this identity',
                (('io.flutter', 'flutter_embedding_release', version),),
            )
            project = root / 'consumer'
            configure_consumer(
                project, sdk, version, decoy, mode='PREFER_PROJECT', official_version=upstream,
            )
            requests_before = len(custom_requests)
            run(profile, sdk, project, 'resolveGraph', '--configuration-cache')
            assert len(custom_requests) - requests_before == 10, custom_requests[requests_before:]
            resolution = json.loads((sdk / 'last-resolution.json').read_text())
            for key in ('toolchain_id', 'catalog_sha256', 'custom_version', 'upstream_engine_revision'):
                assert resolution[key] == selected[key], resolution
            verified_repo = Path(resolution['repository_path'])
            verified_files = {
                str(path.relative_to(verified_repo)): sha256(path)
                for path in verified_repo.rglob('*') if path.is_file()
            }
            expected_files = {str(path.relative_to(expected_repo)): sha256(path) for path in approved_files}
            assert verified_files == expected_files, verified_files
            put(root / f'{profile}-verified-digests.json', json.dumps(expected_files, indent=2))
            expected = [*approved_jars, thirdparty, module, project / 'plugin/build/libs/plugin.jar',
                        upstream_embedding / f'flutter_embedding_profile-{upstream}.jar']
            verify_selected(project, expected)

            run(f'{profile}-offline-warm', sdk, project, 'resolveGraph', '--configuration-cache', '--offline')
            tampered = verified_repo / approved_jars[0].relative_to(expected_repo)
            tampered.write_bytes(b'changed installed JAR')
            output = run(f'{profile}-offline-repair', sdk, project, 'resolveGraph', '--configuration-cache', '--offline')
            assert 'Reusing configuration cache' in output
            assert sha256(tampered) == sha256(approved_jars[0])
            assert len(custom_requests) - requests_before == 10, custom_requests[requests_before:]
            verify_selected(project, expected)

            missing = root / f'missing-{profile}'
            missing_sdk = signed_sdk(
                missing / 'sdk', fixtures / selected['distribution_path'], resolver, custom_url, official_url,
            )
            configure_consumer(missing, missing_sdk, version, decoy, mode='FAIL_ON_PROJECT_REPOS', official_version=upstream)
            embedding = next(path for path in approved_jars if path.name.startswith('flutter_embedding_release-'))
            embedding.unlink()
            run(f'{profile}-missing-signed-jar', missing_sdk, missing, 'resolveGraph', expect='Missing signed artifact')
        assert all('_release' not in request for request in official_requests), official_requests


def exercise_installed_entry(root, gradlew, *, android_sdk=None, agp_version=None):
    installation = root / 'managed installation' / ('a' * 64) / 'darwin-arm64'
    sdk, version, approved = sdk_fixture(
        installation, 'hardened', 'a', 'https://storage.googleapis.com/download.flutter.io',
        directory='flutter',
    )
    put(sdk / 'bin/internal/shorebird_install.tsv', f'sha256:{"a" * 64}\tdarwin-arm64\n')
    gradle_root = sdk / 'packages/flutter_tools/gradle'
    for name in ('settings.gradle.kts', 'build.gradle.kts', 'shorebird_gradle_execution.gradle',
                 'flutter_proguard_rules.pro'):
        shutil.copyfile(GRADLE_FILES / name, gradle_root / name)
    shutil.copytree(GRADLE_FILES / 'src', gradle_root / 'src')
    gradle_state = root / 'caller Gradle state' / installation.parent.name / installation.name
    gradle_state.mkdir(parents=True, mode=0o700)
    (gradle_root / '.gradle').symlink_to(gradle_state, target_is_directory=True)

    project = root / 'consumer' / 'android'
    app_template = GRADLE_FILES.parent / 'templates/app/android.tmpl/settings.gradle.kts.tmpl'
    properties = [f'flutter.sdk={sdk}']
    settings = app_template.read_text()
    if android_sdk is not None:
        properties.append(f'sdk.dir={android_sdk}')
        settings = settings.replace('{{agpVersion}}', agp_version)
        compile_sdks = [int(p.parent.name.removeprefix('android-')) for p in android_sdk.glob('platforms/android-*/android.jar')
                        if p.parent.name.removeprefix('android-').isdigit()]
        assert compile_sdks, f'No Android platforms installed under {android_sdk}'
        put(project / 'app/src/main/AndroidManifest.xml', '<manifest/>\n')
        put(project / 'app/build.gradle', f'''
plugins {{
    id 'com.android.application'
    id 'dev.flutter.flutter-gradle-plugin'
}}
android {{
    namespace = 'fixture.installed'
    compileSdk = {max(compile_sdks)}
    defaultConfig {{
        minSdk = 24
    }}
}}
flutter {{ source = '../..' }}
dependencyLocking {{ lockAllConfigurations() }}
tasks.register('resolveGraph', Sync) {{
    from configurations.releaseRuntimeClasspath
    into layout.buildDirectory.dir('selected')
}}
''')
    else:
        put(project / 'build.gradle', f'''
plugins {{
    id 'java-library'
}}
dependencies {{
    implementation 'io.flutter:flutter_embedding_release:{version}'
}}
tasks.register('resolveGraph', Sync) {{
    from configurations.runtimeClasspath
    into layout.buildDirectory.dir('selected')
}}
''')
        (project / 'app').mkdir()
    settings = '\n'.join(line for line in settings.splitlines() if '{{' not in line)
    put(project / 'settings.gradle.kts', settings + '\n')
    put(project / 'local.properties', '\n'.join(properties) + '\n')
    old_cache = installation / 'bin/cache/flutter/previous-sdk/packages/flutter_tools/gradle'
    cached_settings = put(old_cache / 'settings.gradle.kts', 'error("obsolete cache selected")\n')
    put(old_cache / 'build/libs/gradle-1.0.0.jar', 'untrusted cached plugin')

    def snapshot():
        entries = {}
        for path in gradle_root.rglob('*'):
            if path.is_symlink():
                value = ('link', os.readlink(path))
            else:
                value = sha256(path) if path.is_file() else None
            entries[str(path.relative_to(gradle_root))] = value
        return entries

    before = snapshot()
    outputs = Path(os.environ.get('GRADLE_USER_HOME', Path.home() / '.gradle'))
    outputs = outputs / 'caches/shorebird-flutter-plugin'
    plugin_class = '*/build/classes/**/FlutterAppPluginLoaderPlugin.class'
    existing_classes = set(outputs.glob(plugin_class))
    # The fixture owns the link. Its target models the Gradle caller's writable workspace.
    protected_paths = [gradle_root, *(p for p in gradle_root.rglob('*') if not p.is_symlink())]
    for path in protected_paths:
        path.chmod(0o555 if path.is_dir() else 0o444)
    run = wrapper_runner(root, gradlew, [])
    try:
        run('installed-settings', sdk, project, 'help', '--offline')
        put(cached_settings, 'error("tampered old cached settings executed")\n')
        put(old_cache / 'build/libs/gradle-1.0.0.jar', 'tampered old cached plugin')
        app = project / 'app' if android_sdk is not None else project
        task = ':app:resolveGraph' if android_sdk is not None else 'resolveGraph'
        run('installed-cache-tamper', sdk, project, task, '--offline')
        verify_selected(app, [
            path for path in approved if path.suffix == '.jar'
            and (android_sdk is not None or path.name.startswith(('flutter_embedding_', 'arm64_v8a_')))
        ])
        if android_sdk is not None:
            run('installed-lockfiles', sdk, project, ':generateLockfiles', '--write-locks', '--offline')
            assert f'io.flutter:flutter_embedding_release:{version}' in (app / 'gradle.lockfile').read_text()
        assert snapshot() == before, 'Gradle wrote into or changed the installed Gradle source'
        assert (gradle_state / 'buildOutputCleanup').is_dir(), f'Missing Gradle cleanup state in {gradle_state}'
        plugin_classes = sorted(set(outputs.glob(plugin_class)) - existing_classes)
        assert plugin_classes, f'This fixture created no relocated Flutter Gradle plugin class under {outputs}'
        put(root / 'installed-gradle-paths.json', json.dumps({
            'project_settings': str(project / 'settings.gradle.kts'),
            'public_sdk': str(sdk),
            'included_build_settings': str(gradle_root / 'settings.gradle.kts'),
            'included_build_cache': str(gradle_state),
            'resolver': str(sdk / 'bin/flutter'),
            'compiled_plugin_classes': [str(path) for path in plugin_classes],
        }, indent=2))
    finally:
        for path in protected_paths:
            path.chmod(0o755 if path.is_dir() else 0o644)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--wrapper', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--signed-fixtures', type=Path)
    modes.add_argument('--installed-entry', action='store_true')
    parser.add_argument('--android-sdk', type=Path, help='Use AGP and the Flutter project plugin in the installed-entry fixture')
    parser.add_argument('--agp-version', help='AGP version supported by the selected Gradle wrapper')
    parser.add_argument('--dart', type=Path, help='Host Dart for the signed Flutter resolver fixture')
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    if args.installed_entry:
        if (args.android_sdk is None) != (args.agp_version is None):
            parser.error('Supply both --android-sdk and --agp-version for the Android application configuration')
        exercise_installed_entry(
            args.output.resolve(), args.wrapper.resolve(),
            android_sdk=args.android_sdk.resolve() if args.android_sdk else None,
            agp_version=args.agp_version,
        )
    elif args.signed_fixtures:
        if not args.dart:
            parser.error('--signed-fixtures requires --dart')
        exercise_signed(args.output.resolve(), args.wrapper.resolve(), args.signed_fixtures.resolve(), args.dart.resolve())
    else:
        exercise(args.output.resolve(), args.wrapper.resolve())


if __name__ == '__main__':
    main()
