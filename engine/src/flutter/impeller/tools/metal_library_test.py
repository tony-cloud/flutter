# Copyright 2013 The Flutter Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

from contextlib import redirect_stderr
from io import StringIO
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import metal_library


class MetalLibraryTest(unittest.TestCase):

  def setUp(self):
    temporary = tempfile.TemporaryDirectory()
    self.addCleanup(temporary.cleanup)
    self.root = Path(temporary.name).resolve()
    self.depfile = self.root / 'gen/compute.depfile'
    self.cache = self.root / 'gen/compute.modules'
    self.toolchain = self.root / 'Metal.xctoolchain'
    self.sdk = self.root / 'MacOSX.sdk'

  def arguments(self, platform):
    return [
        '--output', 'shaders/compute.metallib', '--depfile', str(self.depfile), '--source', 'a.metal',
        '--source', 'b.metal', '--metal-version', '2.1', '--platform', platform,
    ]

  def compile_flags(self, debug, language, deployment):
    return [
        '-Wno-unused-variable', '-MMD', '-Oz', '-ffast-math', '-MF', str(self.depfile), '-o',
        'shaders/compute.metallib',
        *(['-g', '-frecord-sources'] if debug else ['-frecord-sources=flat']), language, deployment,
        'a.metal', 'b.metal',
    ]

  def test_default_compiler_commands(self):
    for platform, sdk, language, deployment, debug in (
        ('mac', 'macosx', '--std=macos-metal2.1', '-mmacos-version-min=10.14', True),
        ('ios', 'iphoneos', '--std=ios-metal2.1', '-mios-version-min=11.0', False),
        ('ios-simulator', 'iphonesimulator', '--std=ios-metal2.1', '-miphonesimulator-version-min=11.0', False),
    ):
      with self.subTest(platform=platform), mock.patch.object(subprocess, 'check_output') as execute:
        argv = self.arguments(platform) + (['--debug'] if debug else [])
        self.assertEqual(metal_library.main(argv), 0)
        execute.assert_called_once_with(
            ['xcrun', '-sdk', sdk, 'metal', *self.compile_flags(debug, language, deployment)],
            stderr=subprocess.STDOUT,
            text=True,
        )

  def test_external_compiler_uses_active_shader_sdk_and_per_action_cache(self):
    self.sdk.mkdir()
    alias = self.root / 'MacOSX27.sdk'
    alias.symlink_to(self.sdk)
    for debug in (True, False):
      with (
          self.subTest(debug=debug),
          mock.patch.object(os, 'getcwd', return_value=str(self.root)),
          mock.patch.dict(os.environ, {'SDKROOT': '/another.sdk', 'TOOLCHAINS': 'Another'}, clear=True),
          mock.patch.object(subprocess, 'check_output', side_effect=[f'{alias}\n', '']) as execute,
      ):
        argv = self.arguments('mac') + [
            f'--metal-toolchain-path={self.toolchain}', f'--metal-shader-sdk-path={self.sdk}',
            '--metal-module-cache=gen/compute.modules',
        ] + (['--debug'] if debug else [])
        self.assertEqual(metal_library.main(argv), 0)
        self.assertTrue(self.cache.is_dir())
        self.assertEqual(execute.call_args_list, [
            mock.call(
                ['/usr/bin/xcrun', '--no-cache', '--sdk', 'macosx', '--show-sdk-path'],
                text=True,
                env={},
            ),
            mock.call(
                [str(self.toolchain / 'usr/bin/metal'), f'-fmodules-cache-path={self.cache}',
                 *self.compile_flags(debug, '--std=macos-metal2.1', '-mmacos-version-min=10.14')],
                stderr=subprocess.STDOUT,
                text=True,
                env={'SDKROOT': str(self.sdk)},
            ),
        ])

  def test_changed_active_shader_sdk_prevents_compiler_execution(self):
    another_sdk = self.root / 'another.sdk'
    errors = StringIO()
    with (
        mock.patch.object(os, 'getcwd', return_value=str(self.root)),
        mock.patch.object(subprocess, 'check_output', return_value=f'{another_sdk}\n') as execute,
        redirect_stderr(errors),
        self.assertRaises(SystemExit) as rejected,
    ):
      metal_library.main(self.arguments('mac') + [
          f'--metal-toolchain-path={self.toolchain}', f'--metal-shader-sdk-path={self.sdk}',
          '--metal-module-cache=gen/compute.modules',
      ])
    self.assertEqual(rejected.exception.code, 2)
    self.assertIn(f'active macOS shader SDK is {another_sdk}. Expected {self.sdk}', errors.getvalue())
    self.assertEqual(execute.call_count, 1)

  def test_external_options_require_macos_and_a_cache_inside_the_build(self):
    link = self.root / 'outside'
    link.symlink_to(self.root.parent)
    toolchain = f'--metal-toolchain-path={self.toolchain}'
    sdk = f'--metal-shader-sdk-path={self.sdk}'
    for platform, options in (
        ('mac', [toolchain]),
        ('mac', ['--metal-module-cache=gen/compute.modules']),
        ('mac', [toolchain, '--metal-module-cache=gen/compute.modules']),
        ('mac', [toolchain, sdk, '--metal-module-cache=outside/cache']),
        ('ios', [toolchain, sdk, '--metal-module-cache=gen/compute.modules']),
    ):
      with (
          self.subTest(platform=platform, options=options),
          mock.patch.object(os, 'getcwd', return_value=str(self.root)),
          mock.patch.object(subprocess, 'check_output') as execute,
          redirect_stderr(StringIO()),
          self.assertRaises(SystemExit) as rejected,
      ):
        metal_library.main(self.arguments(platform) + options)
      self.assertEqual(rejected.exception.code, 2)
      execute.assert_not_called()


if __name__ == '__main__':
  unittest.main()
