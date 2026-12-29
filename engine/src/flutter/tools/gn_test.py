# Copyright 2013 The Flutter Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

import importlib.machinery
import importlib.util
import os
import unittest
from unittest import mock

SKY_TOOLS = os.path.dirname(os.path.abspath(__file__))
loader = importlib.machinery.SourceFileLoader('gn', os.path.join(SKY_TOOLS, 'gn'))
gn = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(gn)


class GNTestCase(unittest.TestCase):

  def _expect_build_dir(self, arg_list, expected_build_dir):
    args = gn.parse_args(['gn'] + arg_list)
    self.assertEqual(gn.get_out_dir(args), expected_build_dir)

  def test_get_out_dir(self):
    self._expect_build_dir(['--runtime-mode', 'debug'], os.path.join('out', 'host_debug'))
    self._expect_build_dir(['--runtime-mode', 'release'], os.path.join('out', 'host_release'))
    self._expect_build_dir(['--ios'], os.path.join('out', 'ios_debug'))
    self._expect_build_dir(['--ios', '--darwin-extension-safe'],
                           os.path.join('out', 'ios_debug_extension_safe'))
    self._expect_build_dir(['--ios', '--runtime-mode', 'release'],
                           os.path.join('out', 'ios_release'))
    self._expect_build_dir(['--ios', '--darwin-extension-safe', '--runtime-mode', 'release'],
                           os.path.join('out', 'ios_release_extension_safe'))
    self._expect_build_dir(['--android'], os.path.join('out', 'android_debug'))
    self._expect_build_dir(['--android', '--runtime-mode', 'release'],
                           os.path.join('out', 'android_release'))
    self._expect_build_dir(['--web'], os.path.join('out', 'wasm_debug'))
    self._expect_build_dir(['--web', '--runtime-mode', 'profile'],
                           os.path.join('out', 'wasm_profile'))
    self._expect_build_dir(['--web', '--runtime-mode', 'release'],
                           os.path.join('out', 'wasm_release'))

  def _gn_args(self, arg_list):
    args = gn.parse_args(['gn'] + arg_list)
    return gn.to_gn_args(args)

  def test_to_gn_args(self):
    # This would not necessarily be true on a 32-bit machine?
    self.assertEqual(
        self._gn_args(['--ios', '--simulator', '--simulator-cpu', 'x64'])['target_cpu'], 'x64'
    )
    self.assertEqual(self._gn_args(['--ios'])['target_cpu'], 'arm64')
    self.assertEqual(self._gn_args(['--web'])['flutter_runtime_mode'], 'debug')
    self.assertEqual(
        self._gn_args(['--web', '--runtime-mode', 'profile'])['flutter_runtime_mode'], 'profile'
    )
    self.assertEqual(
        self._gn_args(['--web', '--runtime-mode', 'release'])['flutter_runtime_mode'], 'release'
    )
    self.assertEqual(
        self._gn_args(['--target-os', 'wasm', '--runtime-mode', 'release'])['flutter_runtime_mode'],
        'release'
    )

  def test_ios_device_linker(self):
    linker = '/Applications/Xcode-beta.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/ld'
    with mock.patch.multiple(
        gn,
        get_host_os=mock.Mock(return_value='mac'),
        setup_git_versions=mock.Mock(return_value={'dart_version': 'a' * 40}),
        setup_rbe=mock.Mock(return_value={}),
        setup_apple_sdks=mock.Mock(return_value={}),
    ):
      options = ['--ios', '--no-prebuilt-dart-sdk']
      default = self._gn_args(options)
      self.assertNotIn('ios_device_linker', default)
      args = gn.parse_args(['gn', *options, '--ios-device-linker=' + linker])
      gn.validate_args(args)
      self.assertEqual(gn.to_gn_args(args), {**default, 'ios_device_linker': linker})

  def test_ios_device_linker_rejects_invalid_targets_and_paths(self):
    linker = '/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/ld'
    for host, target, path in (
        ('linux', ['--ios'], linker),
        ('mac', ['--ios', '--simulator'], linker),
        ('mac', ['--mac'], linker),
        ('mac', ['--ios'], linker[1:]),
        ('mac', ['--ios'], '/tmp/..' + linker),
        ('mac', ['--ios'], '/tmp/$(id)' + linker),
        ('mac', ['--ios'], '/tmp/my sdk' + linker),
        ('mac', ['--ios'], '/usr/bin/ld'),
    ):
      with self.subTest(host=host, target=target, path=path):
        args = gn.parse_args(['gn', *target, '--ios-device-linker=' + path])
        with mock.patch.object(gn, 'get_host_os', return_value=host), self.assertRaises(SystemExit):
          gn.validate_args(args)

  def test_mac_sdk_path_preserves_the_discovered_xcode_toolchain(self):
    sdk = '/Library/Developer/CommandLineTools/SDKs/MacOSX14.0.sdk'
    apple_args = {
        'mac_sdk_path': '/prebuilts/SDKs/MacOSX27.0.sdk',
        'mac_platform_path': '/prebuilts/Platforms/MacOSX.platform',
        'ios_device_sdk_path': '/prebuilts/SDKs/iPhoneOS27.0.sdk',
        'mac_host_toolchain_path': '/prebuilts/SDKs/XcodeDefault.xctoolchain',
        'mac_deployment_target': '12.0.0',
    }
    with mock.patch.multiple(
        gn,
        get_host_os=mock.Mock(return_value='mac'),
        setup_git_versions=mock.Mock(return_value={'dart_version': 'a' * 40}),
        setup_rbe=mock.Mock(return_value={}),
        setup_apple_sdks=mock.Mock(return_value=apple_args),
    ):
      for target in (['--mac', '--mac-cpu=arm64'], ['--android', '--android-cpu=arm64'], ['--ios']):
        with self.subTest(target=target):
          options = target + ['--no-prebuilt-dart-sdk']
          default = self._gn_args(options)
          args = gn.parse_args(['gn', *options, '--mac-sdk-path=' + sdk])
          gn.validate_args(args)
          override = gn.to_gn_args(args)
          self.assertEqual(override, {
              **default,
              'mac_sdk_path': sdk,
              'swift_toolchain_path': apple_args['mac_host_toolchain_path'],
          })
          self.assertEqual(default['mac_sdk_path'], apple_args['mac_sdk_path'])
          self.assertNotIn('swift_toolchain_path', default)
          self.assertEqual(
              [arg for arg in gn.to_command_line(override) if arg.startswith('mac_sdk_path=')],
              ['mac_sdk_path="' + sdk + '"'],
          )

  def test_mac_sdk_path_rejects_unsupported_hosts_targets_and_paths(self):
    for host, target, path in (
        ('linux', '--android', '/sdk'),
        ('linux', '--ios', '/sdk'),
        ('mac', '--web', '/sdk'),
        ('mac', '--android', 'relative.sdk'),
        ('mac', '--android', '/invalid path'),
    ):
      with self.subTest(host=host, target=target, path=path):
        args = gn.parse_args(['gn', target, '--mac-sdk-path=' + path])
        with mock.patch.object(gn, 'get_host_os', return_value=host), self.assertRaises(SystemExit):
          gn.validate_args(args)

  def test_cannot_use_android_and_enable_unittests(self):
    with self.assertRaises(Exception):
      self._gn_args(['--android', '--enable-unittests'])

  def test_cannot_use_ios_and_enable_unittests(self):
    with self.assertRaises(Exception):
      self._gn_args(['--ios', '--enable-unittests'])

  def test_parse_size(self):
    self.assertEqual(gn.parse_size('5B'), 5)
    self.assertEqual(gn.parse_size('5KB'), 5 * 2**10)
    self.assertEqual(gn.parse_size('5MB'), 5 * 2**20)
    self.assertEqual(gn.parse_size('5GB'), 5 * 2**30)


if __name__ == '__main__':
  unittest.main()
