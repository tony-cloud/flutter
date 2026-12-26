// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';
import 'dart:ffi';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' show sha256;
import 'package:ffi/ffi.dart';

import '../android/android_sdk.dart';
import '../base/file_system.dart';
import '../base/io.dart';
import '../globals.dart' as globals;
import 'shorebird_apple_provider_admission.dart';
import 'shorebird_build_manifest.dart';
import 'shorebird_deployment_trust.dart';
import 'shorebird_json.dart';
import 'shorebird_linux_deployment.dart';
import 'shorebird_release_artifact.dart';

Never _refuse(String message, {String code = 'distribution_invalid'}) =>
    throw ShorebirdArtifactVerificationException(code, message);

ProcessResult _run(
  List<String> command, {
  Map<String, String>? environment,
  bool includeParentEnvironment = true,
  bool reportError = false,
}) {
  try {
    final ProcessResult result = globals.processManager.runSync(
      command,
      environment: environment,
      includeParentEnvironment: includeParentEnvironment,
    );
    if (result.exitCode != 0) {
      final String detail = reportError ? '${result.stderr}'.trim() : '';
      _refuse(
        '${command.first} did not verify the distribution artifact (exit ${result.exitCode})'
        '${detail.isEmpty ? '' : '\n$detail'}',
      );
    }
    return result;
  } on ProcessException {
    _refuse('Could not run ${command.first}', code: 'distribution_unavailable');
  }
}

String _output(ProcessResult result) => '${result.stdout}\n${result.stderr}';

/// Runs the content and signature checks on one private snapshot. The snapshot
/// is accessible only to the verification user. Final Linux verification opens
/// the real enrolled tree through the trusted installer check instead.
ShorebirdArtifactReport verifyShorebirdHostSnapshot(
  String artifact,
  List<String> splitApks,
  String platform,
  ShorebirdArtifactReport Function(String artifact, List<String> splits) verify,
) {
  if (platform == 'linux') {
    return verify(artifact, splitApks);
  }
  final FileSystem fs = globals.fs;
  final Directory snapshot = fs.systemTempDirectory.createTempSync('shorebird-final-host-');
  try {
    String stage(String source, int index) {
      final Directory parent = snapshot.childDirectory('$index')..createSync();
      final String target = parent.childFile(fs.path.basename(source)).path;
      switch (fs.typeSync(source, followLinks: false)) {
        case FileSystemEntityType.file:
          fs.file(source).copySync(target);
        case FileSystemEntityType.directory:
          if (platform == 'windows') {
            _copyRegularTree(fs.directory(source), fs.directory(target));
          } else if ((platform == 'ios' || platform == 'macos') && globals.platform.isMacOS) {
            // Preserve the sealed bundle's modes, framework links and extended attributes.
            final Directory input = fs.directory(source);
            final Set<String> inputPaths = _bundlePaths(input);
            _run(<String>['/usr/bin/ditto', fs.path.absolute(source), target]);
            final Directory staged = fs.directory(target);
            final Set<String> stagedPaths = _bundlePaths(staged);
            if (inputPaths.length != stagedPaths.length || !stagedPaths.containsAll(inputPaths)) {
              _refuse('The Apple snapshot does not preserve the application namespace');
            }
            _verifyBundleLinks(staged);
          } else {
            _refuse(
              'This host cannot snapshot the expected distribution package',
              code: 'distribution_unavailable',
            );
          }
        case FileSystemEntityType.link:
        case FileSystemEntityType.notFound:
        case FileSystemEntityType.pipe:
        case FileSystemEntityType.unixDomainSock:
          _refuse('The distribution artifact must be a regular file or app directory');
      }
      return target;
    }

    final String main = stage(artifact, 0);
    return verify(main, <String>[
      for (var index = 0; index < splitApks.length; index++) stage(splitApks[index], index + 1),
    ]);
  } finally {
    snapshot.deleteSync(recursive: true);
  }
}

void _copyRegularTree(Directory source, Directory copy) {
  copy.createSync();
  for (final FileSystemEntity entry in source.listSync(followLinks: false)) {
    final String name = entry.basename;
    final String target = copy.childFile(name).path;
    if (copy.fileSystem.typeSync(target, followLinks: false) != FileSystemEntityType.notFound) {
      _refuse('The distribution tree contains colliding path names');
    }
    if (entry is Directory) {
      _copyRegularTree(entry, copy.childDirectory(name));
    } else if (entry is File &&
        source.fileSystem.typeSync(entry.path, followLinks: false) == FileSystemEntityType.file) {
      entry.copySync(target);
    } else {
      _refuse('The distribution tree contains a redirected or unsupported loader path');
    }
  }
}

Set<String> _bundlePaths(Directory app) {
  final FileSystem fs = globals.fs;
  final paths = <String>{};
  final seen = <String>{};
  for (final FileSystemEntity entry in app.listSync(recursive: true, followLinks: false)) {
    final String path = fs.path.relative(entry.path, from: app.path);
    if (!seen.add(path.toLowerCase())) {
      _refuse('The Apple app contains colliding path names');
    }
    paths.add(path);
  }
  return paths;
}

void _verifyBundleLinks(Directory app) {
  final FileSystem fs = globals.fs;
  final String root = app.resolveSymbolicLinksSync();
  for (final FileSystemEntity entry in app.listSync(recursive: true, followLinks: false)) {
    if (entry is Link) {
      if (fs.path.isAbsolute(entry.targetSync()) ||
          !fs.path.isWithin(root, entry.resolveSymbolicLinksSync())) {
        _refuse('The Apple app contains a framework link outside the verified bundle');
      }
    } else if (entry is! Directory &&
        fs.typeSync(entry.path, followLinks: false) != FileSystemEntityType.file) {
      _refuse('The Apple app contains an unsupported filesystem object');
    }
  }
}

/// Creates a directory once per exact archive name, and each file exclusively.
/// If two names are aliases on this host, even through Unicode normalization
/// or a case-insensitive parent component, creation fails.
void _extractSignedAppleBundle(
  Directory destination,
  Map<String, Uint8List Function()> entries,
  String prefix,
) {
  final FileSystem fs = destination.fileSystem;
  final created = <String, Directory>{'': destination};
  final spelling = <String, String>{};
  void requireName(String path) {
    if (spelling.putIfAbsent(path.toLowerCase(), () => path) != path) {
      _refuse('The IPA contains case aliases');
    }
  }

  for (final MapEntry<String, Uint8List Function()> entry in entries.entries) {
    if (!entry.key.startsWith(prefix)) {
      continue;
    }
    final List<String> pieces = entry.key.split('/');
    var parent = destination;
    var relative = '';
    for (final String component in pieces.take(pieces.length - 1)) {
      relative = '$relative$component/';
      requireName(relative);
      parent = created.putIfAbsent(relative, () {
        final Directory child = parent.childDirectory(component);
        if (fs.typeSync(child.path, followLinks: false) != FileSystemEntityType.notFound) {
          _refuse('The IPA contains colliding directory names');
        }
        child.createSync();
        return child;
      });
    }
    requireName('$relative${pieces.last}');
    final File file = parent.childFile(pieces.last);
    try {
      file.createSync(exclusive: true);
      file.writeAsBytesSync(entry.value());
    } on FileSystemException {
      _refuse('The IPA contains colliding file names or could not be extracted');
    }
  }
}

/// Runs the applicable host-native verifier. No caller-supplied signer claim
/// can substitute for a successful platform check of the actual artifact.
Map<String, Object?> verifyShorebirdDistribution(
  ShorebirdDistributionInput input, {
  String Function() windowsSystemDirectory = _windowsSystemDirectory,
}) => switch (input.platform) {
  'android' => _androidSigners(input, windowsSystemDirectory),
  'macos' || 'ios' => _appleSignature(input),
  'windows' => _windowsSignature(input, windowsSystemDirectory),
  'linux' => _linuxDeployment(input),
  _ => _refuse('Unsupported distribution platform', code: 'distribution_unavailable'),
};

Map<String, Object?> _androidSigners(
  ShorebirdDistributionInput input,
  String Function() getWindowsSystemDirectory,
) {
  final AndroidSdkVersion? version = globals.androidSdk?.latestVersion;
  if (version == null) {
    _refuse('Android SDK build-tools are required', code: 'distribution_unavailable');
  }
  final FileSystem fs = globals.fs;
  final bool windows = globals.platform.isWindows;
  final String aapt = version.getBuildToolsPath(windows ? 'aapt.exe' : 'aapt');
  final List<String> apksigner;
  Map<String, String>? signerEnvironment;
  if (windows) {
    // Dart can launch .bat files through cmd.exe even when runInShell is false.
    // Use the SDK JAR and the configured JDK executable directly so package
    // names and profile/temp paths always remain ordinary process arguments.
    final String? java = globals.java?.binaryPath;
    final String jar = fs.path.join(version.getBuildToolsPath('lib'), 'apksigner.jar');
    if (java == null ||
        !fs.path.isAbsolute(java) ||
        fs.path.basename(java).toLowerCase() != 'java.exe' ||
        !fs.file(java).existsSync() ||
        !fs.file(jar).existsSync()) {
      _refuse(
        'The Android SDK apksigner JAR and Windows JDK executable are required',
        code: 'distribution_unavailable',
      );
    }
    signerEnvironment = <String, String>{
      'SystemRoot': fs.path.dirname(getWindowsSystemDirectory()),
    };
    apksigner = <String>[java, '-jar', jar];
  } else {
    apksigner = <String>[version.getBuildToolsPath('apksigner')];
  }
  final List<String> pins = input.manifests.values.single.packageIdentity.android;
  final observed = <String>{};
  final splits = <String>{};
  String? package;
  String? versionCode;
  Map<int?, Set<String>>? baseSigners;
  for (final apk in <String>[input.artifactPath, ...input.splitApks]) {
    final String path = globals.fs.path.absolute(apk);
    final String badging = _output(_run(<String>[aapt, 'dump', 'badging', path]));
    final String? info = RegExp(r'^package: (.+)$', multiLine: true).firstMatch(badging)?.group(1);
    String? field(String name) =>
        info == null ? null : RegExp("(^| )$name='([^']*)'").firstMatch(info)?.group(2);
    final String? name = field('name');
    final String? build = field('versionCode');
    final String? split = field('split');
    if (name == null || name.isEmpty || build == null || build.isEmpty) {
      _refuse('APK package and version metadata are unavailable');
    }
    if (package == null) {
      if (split != null && split.isNotEmpty) {
        _refuse('The main artifact must be the base APK');
      }
      package = name;
      versionCode = build;
    } else if (name != package ||
        build != versionCode ||
        split == null ||
        split.isEmpty ||
        !splits.add(split)) {
      _refuse('The split APKs must name distinct splits of the same package and version');
    }
    final String? minText = RegExp(
      r"^sdkVersion:'([0-9]+)'\r?$",
      multiLine: true,
    ).firstMatch(badging)?.group(1);
    final int min = minText == null ? 24 : int.parse(minText);
    final current = <int?, Set<String>>{};
    // At these boundaries Android changes the applicable APK signature scheme.
    // Also verify the declared API range rather than accepting a single API.
    for (final api in <int?>{null, if (min <= 24) 24, if (min <= 28) 28, if (min <= 33) 33, min}) {
      final String output = _output(
        _run(
          <String>[
            ...apksigner,
            'verify',
            '--print-certs',
            if (api != null) ...<String>['--min-sdk-version', '$api', '--max-sdk-version', '$api'],
            path,
          ],
          environment: signerEnvironment,
          includeParentEnvironment: !windows,
        ),
      );
      final Set<String> signers = RegExp(
        r'^Signer #[0-9]+ certificate SHA-256 digest: ([0-9a-fA-F]{64})\r?$',
        multiLine: true,
      ).allMatches(output).map((RegExpMatch match) => match.group(1)!.toLowerCase()).toSet();
      if (signers.isEmpty || !pins.toSet().containsAll(signers)) {
        _refuse('The APK has a missing or unapproved application signer');
      }
      final Set<String>? base = baseSigners?[api];
      if (baseSigners != null &&
          (base == null || base.length != signers.length || !base.containsAll(signers))) {
        _refuse('The base APK and split APKs have different signer sets');
      }
      current[api] = signers;
      observed.addAll(signers);
    }
    baseSigners ??= current;
  }
  return <String, Object?>{
    'status': 'verified',
    'evidence': 'apk-signing',
    'package': package,
    'version_code': versionCode,
    'signer_sha256': observed.toList()..sort(),
  };
}

Map<String, Object> _verifyAppleLoaderLayout(ShorebirdDistributionInput input, String root) {
  final FileSystem fs = globals.fs;
  final ios = input.platform == 'ios';

  Map<String, Object> plist(String relative) =>
      globals.plistParser.parseFile(fs.path.join(root, relative));

  final Map<String, Object> host = plist(ios ? 'Info.plist' : 'Contents/Info.plist');
  final Object? supported = host['CFBundleSupportedPlatforms'];
  if (host.isEmpty || (ios && (supported is! List<Object?> || !supported.contains('iPhoneOS')))) {
    _refuse('The application metadata does not identify the expected Apple host');
  }
  for (final String path in input.manifests.keys) {
    final String yaml = path.substring(input.appPrefix.length);
    final String resources = yaml.substring(
      0,
      yaml.length - 'flutter_assets/shorebird.yaml'.length,
    );
    final Map<String, Object> app = plist('${resources}Info.plist');
    final Object? assets = app['FLTAssetsPath'];
    if (app['CFBundleIdentifier'] != 'io.flutter.flutter.app' ||
        (input.manifests[path]!.linkedAot && app['CFBundleExecutable'] != 'App') ||
        (assets != null &&
            assets != 'flutter_assets' &&
            !(ios && assets == 'Frameworks/App.framework/flutter_assets'))) {
      _refuse('The Flutter app framework does not resolve its standard loader assets');
    }
  }
  for (final String path in input.engineFiles) {
    final String binary = path.substring(input.appPrefix.length);
    final String dirname = binary.substring(0, binary.lastIndexOf('/'));
    final Map<String, Object> engine = plist('$dirname/${ios ? '' : 'Resources/'}Info.plist');
    if (engine['CFBundleExecutable'] != (ios ? 'Flutter' : 'FlutterMacOS')) {
      _refuse('The Apple framework does not declare its expected Flutter engine executable');
    }
  }
  return host;
}

String? _appleTeam(String root, {String? arch}) {
  final String signature = _output(
    _run(<String>[
      '/usr/bin/codesign',
      '-d',
      '-vv',
      if (arch != null) ...<String>['--architecture', arch],
      root,
    ]),
  );
  final List<String> teams = signature
      .split('\n')
      .where((String line) => line.startsWith('TeamIdentifier='))
      .map((String line) => line.substring('TeamIdentifier='.length))
      .toList();
  return teams.length == 1 && shorebirdAppleTeamId.hasMatch(teams.single) ? teams.single : null;
}

String _macosTeam(ShorebirdDistributionInput input, String root, Object? executable) {
  if (executable is! String ||
      executable.isEmpty ||
      executable == '.' ||
      executable == '..' ||
      executable.contains('/') ||
      executable.contains(r'\')) {
    _refuse('The macOS app has no standard executable name');
  }
  final Uint8List? image = input.entries['Contents/MacOS/$executable']?.call();
  if (image == null) {
    _refuse('The macOS app executable is missing from the verified bundle');
  }
  String? team;
  final Map<String, String> slices = measureShorebirdMachOArchitectures(image);
  for (final String arch in slices.keys) {
    final String? observed = _appleTeam(root, arch: arch == 'aarch64' ? 'arm64' : arch);
    if (observed == null ||
        (team != null && observed != team) ||
        input.manifests.values.any(
          (ShorebirdVerifiedManifest manifest) =>
              !manifest.packageIdentity.apple.contains(observed),
        )) {
      _refuse('The macOS signing team does not match the signed manifest on all architectures');
    }
    team = observed;
  }
  return team!;
}

Map<String, Object?> _appleSignature(ShorebirdDistributionInput input) {
  if (!globals.platform.isMacOS) {
    _refuse('Apple distribution verification requires macOS', code: 'distribution_unavailable');
  }
  final FileSystem fs = globals.fs;
  Directory? extracted;
  try {
    final String root;
    if (input.artifactPath.endsWith('.ipa')) {
      extracted = fs.systemTempDirectory.createTempSync('shorebird-ipa-');
      _extractSignedAppleBundle(extracted, input.entries, input.appPrefix);
      root = fs.path.join(extracted.path, input.appPrefix);
    } else {
      root = fs.path.absolute(input.artifactPath);
    }
    if (RegExp(r'[\x00-\x1f\x7f]').hasMatch(root)) {
      _refuse('The Apple app path contains control characters');
    }
    final ios = input.platform == 'ios';
    final Map<String, Object> host = _verifyAppleLoaderLayout(input, root);
    // The nested bundles need valid signatures. Apply the distribution
    // requirement to the outer app independently of any nested vendor team.
    _run(<String>[
      '/usr/bin/codesign',
      '--verify',
      '--deep',
      '--strict',
      '--all-architectures',
      root,
    ]);
    if (ios) {
      for (final String engine in input.engineFiles) {
        final Uint8List? image = input.entries[engine]?.call();
        if (image == null || !shorebirdIsIosDeviceEngine(image)) {
          _refuse('The iOS Flutter framework is not built for device distribution');
        }
      }
    }
    if (input.manifests.values.any(
      (ShorebirdVerifiedManifest manifest) => manifest.selectionProtocol == 3,
    )) {
      return verifyShorebirdAppleProviderHost(input, root, host);
    }
    final String? team = ios
        ? _appleTeam(root)
        : _macosTeam(input, root, host['CFBundleExecutable']);
    const oid = '1.2.840.113635.100.6';
    final String requirement;
    if (ios) {
      requirement =
          'anchor apple generic and '
          '((certificate 1[field.$oid.2.1] exists and certificate leaf[field.$oid.1.4] exists)'
          ' or (certificate leaf[field.$oid.1.3] exists and '
          'certificate leaf[subject.CN] = "Apple iPhone OS Application Signing" and '
          'certificate 1[subject.CN] = "Apple iPhone Certification Authority"))';
    } else {
      // Apple's processed Mac App Store binary has an Apple leaf certificate.
      // Its TeamIdentifier is sealed by that signature rather than the leaf OU.
      requirement =
          'anchor apple generic and '
          '(certificate leaf[subject.OU] = "$team" or certificate leaf[field.$oid.1.9] exists)';
    }
    _run(<String>[
      '/usr/bin/codesign',
      '--verify',
      '--strict',
      '--all-architectures',
      '-R=$requirement',
      root,
    ]);
    return <String, Object?>{
      'status': 'verified',
      'evidence': ios ? 'ios-device-distribution-signing' : 'macos-code-signing',
      if (team != null) 'team_id': team,
    };
  } finally {
    extracted?.deleteSync(recursive: true);
  }
}

String _windowsSystemDirectory() {
  const size = 32768;
  final Pointer<Utf16> buffer = calloc<Uint16>(size).cast<Utf16>();
  try {
    final int Function(Pointer<Utf16>, int) getDirectory = DynamicLibrary.open('kernel32.dll')
        .lookupFunction<Uint32 Function(Pointer<Utf16>, Uint32), int Function(Pointer<Utf16>, int)>(
          'GetSystemDirectoryW',
        );
    final int length = getDirectory(buffer, size);
    if (length == 0 || length >= size) {
      _refuse('The Windows system directory is unavailable', code: 'distribution_unavailable');
    }
    return buffer.toDartString(length: length);
  } finally {
    calloc.free(buffer);
  }
}

Map<String, Object?> _windowsSignature(
  ShorebirdDistributionInput input,
  String Function() getSystemDirectory,
) {
  if (!globals.platform.isWindows) {
    _refuse('Authenticode verification requires Windows', code: 'distribution_unavailable');
  }
  final FileSystem fs = globals.fs;
  final String system = getSystemDirectory();
  if (!fs.path.isAbsolute(system)) {
    _refuse('The Windows system verifier is unavailable', code: 'distribution_unavailable');
  }
  final String psHome = fs.path.join(system, 'WindowsPowerShell', 'v1.0');
  final String powershell = fs.path.join(psHome, 'powershell.exe');
  const script = r'''
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1')
$signature = Get-AuthenticodeSignature -LiteralPath $env:SHOREBIRD_VERIFY_DLL
if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode' -or
    $null -eq $signature.SignerCertificate) { exit 1 }
$sha = [System.Security.Cryptography.SHA256]::Create()
try {
  [BitConverter]::ToString($sha.ComputeHash($signature.SignerCertificate.RawData)).Replace('-', '').ToLowerInvariant()
} finally { $sha.Dispose() }
''';
  final String path = fs.path.absolute(fs.path.join(input.artifactPath, input.engineFiles.single));
  final ProcessResult result = _run(
    <String>[powershell, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script],
    environment: <String, String>{
      'SHOREBIRD_VERIFY_DLL': path,
      'SystemRoot': fs.path.dirname(system),
      'PSModulePath': fs.path.join(psHome, 'Modules'),
    },
    includeParentEnvironment: false,
  );
  final String digest = '${result.stdout}'.trim();
  if (!shorebirdLowerHexDigest.hasMatch(digest) ||
      !input.manifests.values.single.packageIdentity.windows!.contains(digest)) {
    _refuse('The Authenticode engine signer does not match the signed manifest');
  }
  return <String, Object?>{
    'status': 'verified',
    'evidence': 'windows-engine-authenticode',
    'signer_sha256': digest,
  };
}

Map<String, Object?> _linuxDeployment(ShorebirdDistributionInput input) {
  if (!globals.platform.isLinux) {
    _refuse('Protected installation verification requires Linux', code: 'distribution_unavailable');
  }
  final FileSystem fs = globals.fs;
  if (fs.typeSync(input.artifactPath, followLinks: false) != FileSystemEntityType.directory) {
    _refuse('Verify the actual installed Linux bundle directory');
  }
  final String arch = input.arches.single;
  final String root = fs.path.absolute(input.artifactPath);
  final ShorebirdVerifiedManifest policy = input.manifests.values.single;
  const python = '/usr/bin/python3';
  if (!fs.file(python).existsSync()) {
    _refuse('/usr/bin/python3 is unavailable', code: 'distribution_unavailable');
  }
  final ProcessResult result = _run(
    <String>[
      python,
      '-I',
      '-S',
      '-c',
      shorebirdLinuxDeploymentScript,
      root,
      policy.manifestSha256,
      arch,
      if (const <int>{2, 3}.contains(policy.selectionProtocol)) '--require-scope',
    ],
    includeParentEnvironment: false,
    reportError: true,
  );
  final Object? response = decodeShorebirdJson(
    '${result.stdout}'.trim(),
    document: 'Linux deployment',
  );
  if (response is! Map<String, Object?> ||
      response['files'] is! Map<String, Object?> ||
      response['runner'] is! String) {
    _refuse('The Linux deployment verifier returned invalid evidence');
  }
  final files = response['files']! as Map<String, Object?>;
  for (final MapEntry<String, String> observed in input.observedHashes.entries) {
    if (files[observed.key] != observed.value) {
      _refuse('The inspected installed file changed during verification: ${observed.key}');
    }
  }
  const aot = 'lib/libapp.so';
  Uint8List readVerified(String path) {
    final Uint8List? bytes = input.entries[path]?.call();
    if (bytes == null || files[path] != sha256.convert(bytes).toString()) {
      _refuse('The inspected installed file changed during verification: $path');
    }
    return bytes;
  }

  if (shorebirdEngineHeaderArch('linux', readVerified(aot)) != arch) {
    _refuse('The original AOT image has the wrong architecture');
  }
  final Object? versions = decodeShorebirdJson(
    utf8.decode(readVerified('data/flutter_assets/version.json')),
    document: 'Linux release version',
  );
  if (versions is! Map<String, Object?> ||
      versions['version'] is! String ||
      versions['build_number'] is! String) {
    _refuse('The installed Linux version does not have version and build_number strings');
  }
  final version = versions['version']! as String;
  final buildNumber = versions['build_number']! as String;
  if (version.isEmpty || version.contains('\u0000') || buildNumber.contains('\u0000')) {
    _refuse('The installed Linux version is invalid');
  }
  final releaseVersion = buildNumber.isEmpty ? version : '$version+$buildNumber';
  final scope = 'data/flutter_assets/shorebird_release_scope_linux_$arch.json';
  final bool scoped = const <int>{2, 3}.contains(policy.selectionProtocol);
  if (scoped || files.containsKey(scope)) {
    final Object? decoded = decodeShorebirdJson(
      utf8.decode(readVerified(scope)),
      document: 'Linux release scope',
    );
    const keys = <String>{
      'app_id',
      'release_version',
      'platform',
      'arch',
      'base_artifact_hash',
      'host_abi_hash',
      'runtime_profile',
    };
    if (decoded is! Map<String, Object?> ||
        decoded.length != keys.length ||
        !decoded.keys.toSet().containsAll(keys) ||
        decoded['app_id'] != policy.appId ||
        decoded['platform'] != 'linux' ||
        decoded['arch'] != arch ||
        decoded['base_artifact_hash'] != files[aot] ||
        decoded['host_abi_hash'] != null ||
        decoded['runtime_profile'] != 'native-aot' ||
        decoded['release_version'] != releaseVersion ||
        (scoped && releaseVersion != policy.releaseBuildId)) {
      _refuse('The protected Linux scope does not match its original AOT release');
    }
  }
  return <String, Object?>{
    'status': 'verified',
    'evidence': 'linux-protected-installation',
    'install_root': root,
    'runner': response['runner'],
    'receipt': response['receipt'],
    'manifest_sha256': policy.manifestSha256,
    'files': files,
    'elf_loader': 'standard-flutter-needed-and-origin-lib',
    'runtime_admission': 'unmeasured',
  };
}
