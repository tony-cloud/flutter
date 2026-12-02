// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

/// The scalar in the signed prefix of compiled hardened YAML.
const kShorebirdDeploymentTrustKey = 'deployment_trust';

const kShorebirdAndroidIdentityKey = 'android_signing_cert_sha256';
const kShorebirdAppleIdentityKey = 'apple_team_ids';
const kShorebirdWindowsIdentityKey = 'windows_signing_cert_sha256';

const kShorebirdDeploymentTrust = <String, String>{
  'android': 'android-installed-signers',
  'macos': 'macos-team',
  'windows': 'windows-authenticode-engine',
  'ios': 'ios-signed-distribution',
  'linux': 'linux-protected-deployment',
};

const kShorebirdSupportedArches = <String, Set<String>>{
  'android': <String>{'arm', 'aarch64', 'x86', 'x86_64'},
  'ios': <String>{'aarch64'},
  'linux': <String>{'aarch64', 'x86_64'},
  'macos': <String>{'aarch64', 'x86_64'},
  'windows': <String>{'aarch64', 'x86_64'},
};

const kShorebirdDevelopmentFixture = 'development-fixture';

final shorebirdLowerHexDigest = RegExp(r'^[0-9a-f]{64}$');
final shorebirdSha256Id = RegExp(r'^sha256:[0-9a-f]{64}$');
final shorebirdAppleTeamId = RegExp(r'^[A-Z0-9]{10}$');

/// The signer arrays of the signed build manifest.
class ShorebirdPackageIdentity {
  const ShorebirdPackageIdentity({required this.android, required this.apple, this.windows});

  factory ShorebirdPackageIdentity.fromJson(Object? json) {
    if (json is! Map<String, Object?> ||
        json.keys.any(
          (String field) => !const <String>{
            kShorebirdAndroidIdentityKey,
            kShorebirdAppleIdentityKey,
            kShorebirdWindowsIdentityKey,
          }.contains(field),
        )) {
      throw const FormatException('invalid package_identity fields');
    }

    List<String> pins(String field, RegExp pattern) {
      final Object? list = json[field];
      if (list is! List<Object?> ||
          list.any((Object? item) => item is! String || !pattern.hasMatch(item))) {
        throw FormatException('invalid $field');
      }
      return list.cast<String>();
    }

    final List<String>? windows = json.containsKey(kShorebirdWindowsIdentityKey)
        ? pins(kShorebirdWindowsIdentityKey, shorebirdLowerHexDigest)
        : null;
    if (windows != null && windows.isEmpty) {
      throw const FormatException('the Windows identity list must be nonempty when present');
    }
    return ShorebirdPackageIdentity(
      android: pins(kShorebirdAndroidIdentityKey, shorebirdLowerHexDigest),
      apple: pins(kShorebirdAppleIdentityKey, shorebirdAppleTeamId),
      windows: windows,
    );
  }

  final List<String> android;
  final List<String> apple;
  final List<String>? windows;

  bool get hasSigners => android.isNotEmpty || apple.isNotEmpty || windows != null;

  Map<String, List<String>> toJson() => <String, List<String>>{
    kShorebirdAndroidIdentityKey: android,
    kShorebirdAppleIdentityKey: apple,
    if (windows case final List<String> pins) kShorebirdWindowsIdentityKey: pins,
  };

  /// Validates the authenticated declaration and its target-specific signer lists.
  String? deploymentProblem(String platform, Object? declaration, {required bool development}) {
    final String? expected = kShorebirdDeploymentTrust[platform];
    if (expected == null) {
      return 'unsupported deployment target $platform';
    }
    if (declaration == kShorebirdDevelopmentFixture && development && !hasSigners) {
      return null;
    }
    if (declaration != expected) {
      return '$platform requires $kShorebirdDeploymentTrustKey: $expected';
    }
    if ((platform == 'android') != android.isNotEmpty ||
        (platform == 'macos') != apple.isNotEmpty ||
        (platform == 'windows') != (windows != null)) {
      return '$platform requires its own package signer list and excludes other signer types';
    }
    return null;
  }
}
