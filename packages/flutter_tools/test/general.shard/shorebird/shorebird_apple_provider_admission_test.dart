// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:typed_data';

import 'package:file/file.dart';
import 'package:file/memory.dart';
import 'package:flutter_tools/src/shorebird/shorebird_apple_host_identity.dart';
import 'package:flutter_tools/src/shorebird/shorebird_apple_provider_admission.dart';
import 'package:flutter_tools/src/shorebird/shorebird_deployment_trust.dart';
import 'package:flutter_tools/src/shorebird/shorebird_release_artifact.dart';
import 'package:test/fake.dart';

import '../../src/common.dart';
import '../../src/context.dart';
import 'shorebird_engine_fixtures.dart';

const _root = '/dist/Host.app';
const _app = 'LEGACYPRE1.com.example.host';
const _team = 'ZZZZTEAM12';
const _plist =
    '''
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.example.host</string>
<key>CFBundleExecutable</key><string>Host</string>
<key>ShorebirdInstallationKeyAccessGroup</key><string>$_app</string>
</dict></plist>
''';

class _Manifest extends Fake implements ShorebirdVerifiedManifest {
  _Manifest(List<String> teams)
    : packageIdentity = ShorebirdPackageIdentity(android: const <String>[], apple: teams);

  @override
  final ShorebirdPackageIdentity packageIdentity;
}

void main() {
  late MemoryFileSystem fs;
  late FakeProcessManager processes;

  setUp(() {
    fs = MemoryFileSystem.test();
    processes = FakeProcessManager.empty();
  });

  Map<String, Object?> verify({bool ios = true, List<String>? teams}) {
    final prefix = ios ? 'Payload/Host.app/' : '';
    final Uint8List image = ios ? machoEngineFixture() : _universal();
    return verifyShorebirdAppleProviderHost(
      ShorebirdDistributionInput(
        platform: ios ? 'ios' : 'macos',
        artifactPath: ios ? '/tmp/host.ipa' : _root,
        appPrefix: prefix,
        splitApks: const <String>[],
        engineFiles: const <String>[],
        manifests: <String, ShorebirdVerifiedManifest>{
          'aarch64': _Manifest(teams ?? (ios ? const <String>[] : const <String>[_team])),
        },
        entries: <String, Uint8List Function()>{
          (ios ? '${prefix}Host' : 'Contents/MacOS/Host'): () => image,
        },
        arches: const <String>{'aarch64'},
        observedHashes: const <String, String>{},
      ),
      _root,
      const <String, Object>{
        'CFBundleIdentifier': 'com.example.host',
        'CFBundleExecutable': 'Host',
        kShorebirdAppleInstallationGroup: _app,
      },
    );
  }

  FakeCommand describe(String arch, int leaf, {bool ios = true}) => FakeCommand(
    command: <Pattern>[
      '/usr/bin/codesign',
      '--display',
      '-vv',
      '--architecture',
      arch,
      '--xml',
      '--entitlements',
      '-',
      RegExp('^--extract-certificates=.*/${arch == 'arm64' ? 'aarch64' : arch}-\$'),
      _root,
    ],
    stdout:
        '''
<plist version="1.0"><dict>
<key>${ios ? '' : 'com.apple.'}application-identifier</key><string>$_app</string>
<key>com.apple.developer.team-identifier</key><string>$_team</string>
</dict></plist>
''',
    stderr: 'TeamIdentifier=$_team\n',
    onRun: (List<String> args) {
      final String prefix = args[8].substring('--extract-certificates='.length);
      fs.file('${prefix}0').writeAsBytesSync(<int>[leaf]);
    },
  );

  FakeCommand require(String arch, String oid, {bool match = false}) => FakeCommand(
    command: <Pattern>[
      '/usr/bin/codesign',
      '--verify',
      '--strict',
      '--architecture',
      arch,
      RegExp('^-R=.*field\\.1\\.2\\.840\\.113635\\.100\\.6\\.${RegExp.escape(oid)}\\]'),
      _root,
    ],
    exitCode: match ? 0 : 1,
  );

  testUsingContext('recognizes the Apple-processed iOS signer without a profile', () {
    fs.file('$_root/Info.plist')
      ..createSync(recursive: true)
      ..writeAsStringSync(_plist);
    processes.addCommands(<FakeCommand>[
      describe('arm64', 1),
      require('arm64', '1.3', match: true),
      require('arm64', '1.4'),
    ]);
    expect(verify()['evidence'], 'ios-app-store-delivered');
    expect(processes.hasRemainingExpectations, isFalse);
  }, overrides: <Type, Generator>{FileSystem: () => fs, ProcessManager: () => processes});

  for (final ios in <bool>[true, false]) {
    testUsingContext(
      ios
          ? 'rejects an iOS runtime pin even when the team matches'
          : 'rejects a mismatched macOS team',
      () {
        fs.file(ios ? '$_root/Info.plist' : '$_root/Contents/Info.plist')
          ..createSync(recursive: true)
          ..writeAsStringSync(_plist);
        processes.addCommands(<FakeCommand>[
          describe('arm64', 1, ios: ios),
          require('arm64', ios ? '1.3' : '1.9', match: true),
          require('arm64', ios ? '1.4' : '1.13'),
          if (!ios) require('arm64', '1.7'),
        ]);
        expect(
          () => verify(ios: ios, teams: <String>[if (ios) _team else 'OTHERTEAM1']),
          throwsA(
            isA<ShorebirdArtifactVerificationException>().having(
              (ShorebirdArtifactVerificationException error) => error.message,
              'manifest failure',
              contains(ios ? 'runtime signer pins' : 'signing team differs'),
            ),
          ),
        );
        expect(processes.hasRemainingExpectations, isFalse);
      },
      overrides: <Type, Generator>{FileSystem: () => fs, ProcessManager: () => processes},
    );
  }

  testUsingContext('requires a checked profile for a developer-signed iOS export', () {
    fs.file('$_root/Info.plist')
      ..createSync(recursive: true)
      ..writeAsStringSync(_plist);
    processes.addCommands(<FakeCommand>[
      describe('arm64', 1),
      require('arm64', '1.3'),
      require('arm64', '1.4', match: true),
    ]);
    expect(
      verify,
      throwsA(
        isA<ShorebirdArtifactVerificationException>().having(
          (ShorebirdArtifactVerificationException error) => error.message,
          'profile failure',
          contains('provisioning profile'),
        ),
      ),
    );
    expect(processes.hasRemainingExpectations, isFalse);
  }, overrides: <Type, Generator>{FileSystem: () => fs, ProcessManager: () => processes});

  testUsingContext('requires the same leaf signer on both main executable slices', () {
    fs.file('$_root/Contents/Info.plist')
      ..createSync(recursive: true)
      ..writeAsStringSync(_plist);
    processes.addCommands(<FakeCommand>[
      for (final (String arch, int leaf) in <(String, int)>[
        ('arm64', 1),
        ('x86_64', 2),
      ]) ...<FakeCommand>[
        describe(arch, leaf, ios: false),
        require(arch, '1.9', match: true),
        require(arch, '1.13'),
        require(arch, '1.7'),
      ],
    ]);
    expect(
      () => verify(ios: false),
      throwsA(
        isA<ShorebirdArtifactVerificationException>().having(
          (ShorebirdArtifactVerificationException error) => error.message,
          'slice failure',
          contains('different provisioning identities'),
        ),
      ),
    );
    expect(processes.hasRemainingExpectations, isFalse);
  }, overrides: <Type, Generator>{FileSystem: () => fs, ProcessManager: () => processes});
}

Uint8List _universal() {
  final Uint8List arm = machoEngineFixture();
  final Uint8List x64 = machoEngineFixture();
  ByteData.sublistView(x64).setUint32(4, 0x01000007, Endian.little);
  final bytes = Uint8List(0x1400 + x64.length);
  final data = ByteData.sublistView(bytes)
    ..setUint32(0, 0xcafebabe)
    ..setUint32(4, 2);
  for (final (int entry, int cpu, int offset, Uint8List image) in <(int, int, int, Uint8List)>[
    (8, 0x0100000c, 0x1000, arm),
    (28, 0x01000007, 0x1400, x64),
  ]) {
    data
      ..setUint32(entry, cpu)
      ..setUint32(entry + 8, offset)
      ..setUint32(entry + 12, image.length);
    bytes.setRange(offset, offset + image.length, image);
  }
  return bytes;
}
