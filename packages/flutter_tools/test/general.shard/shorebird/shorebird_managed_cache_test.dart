// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'package:file/memory.dart';
import 'package:flutter_tools/src/base/file_system.dart';
import 'package:flutter_tools/src/base/logger.dart';
import 'package:flutter_tools/src/base/os.dart';
import 'package:flutter_tools/src/base/platform.dart';
import 'package:flutter_tools/src/cache.dart';
import 'package:flutter_tools/src/flutter_cache.dart';
import 'package:flutter_tools/src/runner/flutter_command_runner.dart';

import '../../src/common.dart';
import '../../src/fake_http_client.dart';
import '../../src/fake_process_manager.dart';
import '../../src/fakes.dart';

void main() {
  test('control startup applies only to actual top-level Shorebird commands', () {
    expect(
      FlutterCommandRunner.shorebirdControlCommand(<String>[
        '--no-version-check',
        'shorebird-resolve-artifacts',
        '--android-maven',
      ]),
      'shorebird-resolve-artifacts',
    );
    expect(
      FlutterCommandRunner.shorebirdControlCommand(<String>[
        'shorebird-verify-artifact',
        '--trust-only',
      ]),
      'shorebird-verify-artifact',
    );
    expect(
      FlutterCommandRunner.shorebirdControlCommand(<String>[
        'analyze',
        'shorebird-resolve-artifacts',
      ]),
      isNull,
    );
    expect(
      FlutterCommandRunner.shorebirdControlCommand(<String>[
        '--device-id',
        'shorebird-resolve-artifacts',
        'analyze',
      ]),
      isNull,
    );
    expect(
      FlutterCommandRunner.shorebirdControlCommand(<String>[
        '--version',
        'shorebird-resolve-artifacts',
      ]),
      isNull,
    );
  });

  test('managed stamps write only within the allocated state directory', () {
    final fs = MemoryFileSystem.test();
    final Directory root = fs.directory('/flutter');
    final Directory cacheRoot = fs.directory('/flutter/bin/cache');
    final Directory state = fs.directory('/flutter/bin/cache/shorebird/state')
      ..createSync(recursive: true);
    fs.file('/flutter/bin/internal/shorebird_install.tsv')
      ..createSync(recursive: true)
      ..writeAsStringSync('sha256:${'a' * 64}\tdarwin-arm64\n');
    cacheRoot.childFile('engine.stamp').writeAsStringSync('protected-engine');
    final cache = Cache.test(rootOverride: root, processManager: FakeProcessManager.any());

    cache.setStampFor('ios-sdk', 'artifact-version');
    expect(cacheRoot.childFile('ios-sdk.stamp').existsSync(), isFalse);
    expect(state.childFile('ios-sdk.stamp').readAsStringSync(), 'artifact-version');
    expect(cache.getStampFor('engine'), 'protected-engine');

    fs
        .link('/flutter/bin/cache/shorebird/state/redirected.stamp')
        .createSync(cacheRoot.childFile('engine.stamp').path);
    expect(() => cache.setStampFor('redirected', 'other'), throwsToolExit());
    expect(cache.getStampFor('engine'), 'protected-engine');
  });

  test('an incomplete installed tool package config cannot trigger a Pub rewrite', () async {
    final fs = MemoryFileSystem.test();
    final logger = BufferLogger.test();
    final processManager = FakeProcessManager.any();
    final os = OperatingSystemUtils(
      fileSystem: fs,
      logger: logger,
      platform: FakePlatform(),
      processManager: processManager,
    );
    final dependencies = PubDependencies(
      flutterRoot: () => '/flutter',
      hardenedToolchain: () => true,
      logger: logger,
      pub: () => throw StateError('Managed tools must not use ambient Pub dependencies'),
      projectFactory: FakeFlutterProjectFactory(),
    );

    expect(await dependencies.isUpToDate(fs), isFalse);
    await expectLater(
      dependencies.update(
        ArtifactUpdater(
          operatingSystemUtils: os,
          logger: logger,
          fileSystem: fs,
          tempStorage: fs.directory('/downloads'),
          httpClient: FakeHttpClient.any(),
          platform: FakePlatform(),
          allowedBaseUrls: <String>[],
        ),
        logger,
        fs,
        os,
      ),
      throwsToolExit(message: 'The installed Flutter tool package configuration is incomplete.'),
    );
  });
}
