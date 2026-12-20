// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:typed_data';

import 'package:collection/collection.dart';
import 'package:crypto/crypto.dart' show sha256;

import '../base/file_system.dart';
import '../base/io.dart';
import '../globals.dart' as globals;
import 'shorebird_apple_host_identity.dart';
import 'shorebird_apple_provisioning.dart';
import 'shorebird_build_manifest.dart';
import 'shorebird_deployment_trust.dart';
import 'shorebird_release_artifact.dart';

Never _reject(String message, {String code = 'distribution_invalid'}) =>
    throw ShorebirdArtifactVerificationException(code, message);

/// Verifies provisioning for the private Keychain group of a protocol 3 app.
///
/// The caller has already checked nested code and loader paths in the same
/// private snapshot. Classify and measure the actual outer executable slices,
/// then check their signed identity against the profile or Apple Store signer.
Map<String, Object?> verifyShorebirdAppleProviderHost(
  ShorebirdDistributionInput input,
  String root,
  Map<String, Object> info,
) {
  final FileSystem fs = globals.fs;
  final ios = input.platform == 'ios';
  final Object? executable = info['CFBundleExecutable'];
  if (executable is! String ||
      executable.isEmpty ||
      executable == '.' ||
      executable == '..' ||
      RegExp(r'[\x00-\x1f\x7f/\\]').hasMatch(executable)) {
    _reject('The Apple app has no standard main executable');
  }
  final mainPath = ios ? '${input.appPrefix}$executable' : 'Contents/MacOS/$executable';
  final Uint8List? executableBytes = input.entries[mainPath]?.call();
  if (executableBytes == null) {
    _reject('The Apple main executable is missing from the verified package');
  }
  final Map<String, String> architectures = measureShorebirdMachOArchitectures(executableBytes);
  if (architectures.isEmpty ||
      ios && (architectures.length != 1 || !architectures.containsKey('aarch64'))) {
    _reject('The signed Apple app does not contain the expected device slices');
  }

  final Directory app = fs.directory(root);
  final Directory bundle = ios ? app : app.childDirectory('Contents');
  final File plist = bundle.childFile('Info.plist');
  final Directory scratch = fs.systemTempDirectory.createTempSync('shorebird-apple-signing-');
  try {
    verifyShorebirdAppleInfoKeys(_readRegular(plist, maximum: 512 * 1024));
    _AppleSlice? admitted;
    for (final String arch in architectures.keys) {
      final _AppleSlice slice = _readSlice(
        root: root,
        ios: ios,
        architecture: arch == 'aarch64' ? 'arm64' : arch,
        prefix: scratch.childFile('$arch-').path,
        info: info,
      );
      final previous = admitted;
      const strings = ListEquality<String>();
      const bytes = ListEquality<int>();
      if (previous != null &&
          (previous.team != slice.team ||
              previous.signerClass != slice.signerClass ||
              previous.identity.applicationId != slice.identity.applicationId ||
              !bytes.equals(previous.leafSha256, slice.leafSha256) ||
              !strings.equals(previous.identity.keychainGroups, slice.identity.keychainGroups))) {
        _reject('The signed Apple executable slices have different provisioning identities');
      }
      if (input.manifests.values.any(
        (ShorebirdVerifiedManifest manifest) => ios
            ? manifest.packageIdentity.hasSigners
            : !manifest.packageIdentity.apple.contains(slice.team),
      )) {
        _reject(
          ios
              ? 'The verified iOS build manifest must omit runtime signer pins'
              : 'The Apple signing team differs from the verified build manifest',
        );
      }
      admitted = slice;
    }

    final _AppleSlice slice = admitted!;
    final String distribution;
    if (slice.signerClass == 'apple-processed-store') {
      distribution = ios ? 'ios-app-store-delivered' : 'mac-app-store-delivered';
    } else {
      final File profile = bundle.childFile(
        ios ? 'embedded.mobileprovision' : 'embedded.provisionprofile',
      );
      distribution = verifyShorebirdAppleProvisioning(
        _readRegular(profile, maximum: 4 * 1024 * 1024),
        ShorebirdAppleProvisioningHost(
          platform: input.platform,
          signerClass: slice.signerClass,
          leafDerSha256: slice.leafSha256,
          bundleIdentifier: slice.identity.bundleId,
          teamIdentifier: slice.team,
          applicationIdentifier: slice.identity.applicationId,
          appGroup: slice.identity.applicationId,
          keychainGroups: slice.identity.keychainGroups,
        ),
      );
    }
    return <String, Object?>{
      'status': 'verified',
      'evidence': distribution,
      'team_id': slice.team,
      'application_identifier': slice.identity.applicationId,
    };
  } on FormatException catch (error) {
    _reject(error.message);
  } on UnsupportedError catch (error) {
    _reject(
      error.message ?? 'Apple provisioning verification is unavailable',
      code: 'distribution_unavailable',
    );
  } finally {
    scratch.deleteSync(recursive: true);
  }
}

Uint8List _readRegular(File file, {required int maximum}) {
  try {
    if (file.fileSystem.typeSync(file.path, followLinks: false) != FileSystemEntityType.file ||
        file.lengthSync() == 0 ||
        file.lengthSync() > maximum) {
      _reject(
        'The verified Apple app is missing required signing metadata or its provisioning profile',
      );
    }
    return file.readAsBytesSync();
  } on FileSystemException {
    _reject('Could not read the verified Apple signing metadata');
  }
}

typedef _AppleSlice = ({
  String team,
  String signerClass,
  Uint8List leafSha256,
  ShorebirdAppleHostIdentity identity,
});

_AppleSlice _readSlice({
  required String root,
  required bool ios,
  required String architecture,
  required String prefix,
  required Map<String, Object> info,
}) {
  final ProcessResult details = _codesign(<String>[
    '--display',
    '-vv',
    '--architecture',
    architecture,
    '--xml',
    '--entitlements',
    '-',
    '--extract-certificates=$prefix',
    root,
  ]);
  if (details.exitCode != 0) {
    _reject('Could not read the signed outer Apple executable claims');
  }
  const teamPrefix = 'TeamIdentifier=';
  final List<String> teams = (details.stderr as String)
      .split('\n')
      .where((String line) => line.startsWith(teamPrefix))
      .map((String line) => line.substring(teamPrefix.length).trimRight())
      .toList();
  if (teams.length != 1 || !shorebirdAppleTeamId.hasMatch(teams.single)) {
    _reject('The signed outer Apple executable has no unique team');
  }
  final String team = teams.single;
  final ShorebirdAppleHostIdentity identity = verifyShorebirdAppleHostIdentity(
    info: info,
    signedEntitlements: details.stdout as String,
    team: team,
    ios: ios,
  );
  final File leaf = globals.fs.file('${prefix}0');
  final List<int> digest = sha256.convert(_readRegular(leaf, maximum: 32 * 1024)).bytes;
  final Map<String, String> requirements = _requirements(ios: ios, team: team);
  final classes = <String>[
    for (final MapEntry(key: String signer, value: String requirement) in requirements.entries)
      if (_codesign(<String>[
            '--verify',
            '--strict',
            '--architecture',
            architecture,
            '-R=$requirement',
            root,
          ]).exitCode ==
          0)
        signer,
  ];
  if (classes.length != 1) {
    _reject('The outer Apple executable has no unique supported production distribution signer');
  }
  return (
    team: team,
    signerClass: classes.single,
    leafSha256: Uint8List.fromList(digest),
    identity: identity,
  );
}

ProcessResult _codesign(List<String> arguments) {
  try {
    return globals.processManager.runSync(<String>['/usr/bin/codesign', ...arguments]);
  } on ProcessException {
    _reject('Apple signing verification requires codesign', code: 'distribution_unavailable');
  }
}

Map<String, String> _requirements({required bool ios, required String team}) {
  const oid = '1.2.840.113635.100.6';
  const apple = 'anchor apple generic';
  const wwdr = 'certificate 1[field.$oid.2.1] exists';
  const distribution = 'certificate leaf[field.$oid.1.4] exists';
  final developer = 'certificate leaf[subject.OU] = "$team"';
  if (ios) {
    return <String, String>{
      'apple-processed-store':
          '$apple and certificate leaf[field.$oid.1.3] exists and '
          'certificate leaf[subject.CN] = "Apple iPhone OS Application Signing" and '
          'certificate 1[subject.CN] = "Apple iPhone Certification Authority"',
      'ios-device-distribution': '$apple and $wwdr and $distribution and $developer',
    };
  }
  return <String, String>{
    'apple-processed-store': '$apple and certificate leaf[field.$oid.1.9] exists',
    'developer-id-application':
        '$apple and certificate 1[field.$oid.2.6] exists and '
        'certificate leaf[field.$oid.1.13] exists and $developer',
    'mac-app-store-submission':
        '$apple and $wwdr and (certificate leaf[field.$oid.1.7] exists or $distribution) and $developer',
  };
}
