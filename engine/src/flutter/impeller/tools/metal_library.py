# Copyright 2013 The Flutter Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

import sys

import argparse
import errno
import os
import subprocess


def make_directories(path):
  try:
    os.makedirs(path)
  except OSError as exc:
    if exc.errno == errno.EEXIST and os.path.isdir(path):
      pass
    else:
      raise


def main(argv=None):
  parser = argparse.ArgumentParser()
  parser.add_argument(
      '--output', type=str, required=True, help='The location to generate the Metal library to.'
  )
  parser.add_argument('--depfile', type=str, required=True, help='The location of the depfile.')
  parser.add_argument(
      '--source',
      type=str,
      action='append',
      required=True,
      help='The source file to compile. Can be specified multiple times.'
  )
  parser.add_argument(
      '--platform',
      required=True,
      choices=['mac', 'ios', 'ios-simulator'],
      help='Select the platform.'
  )
  parser.add_argument(
      '--metal-version', required=True, help='The language standard version to compile for.'
  )
  parser.add_argument('--debug', action='store_true', help='Generate debugging information.')
  parser.add_argument('--metal-toolchain-path', help='Absolute path to an external Metal.xctoolchain.')
  parser.add_argument('--metal-shader-sdk-path', help='Canonical path to the active Xcode macOS SDK.')
  parser.add_argument('--metal-module-cache', help='Module cache directory under the GN build output.')

  args = parser.parse_args(argv)
  external_inputs = (args.metal_toolchain_path, args.metal_shader_sdk_path, args.metal_module_cache)
  if any(value is not None for value in external_inputs):
    if not all(external_inputs) or args.platform != 'mac':
      parser.error('the external Metal toolchain, shader SDK, and module cache must be supplied together for mac')
    if not os.path.isabs(args.metal_toolchain_path):
      parser.error('--metal-toolchain-path requires an absolute path')
    if not os.path.isabs(args.metal_shader_sdk_path):
      parser.error('--metal-shader-sdk-path requires an absolute path')
    build_dir = os.getcwd()
    module_cache = os.path.realpath(args.metal_module_cache)
    if module_cache == build_dir or os.path.commonpath([build_dir, module_cache]) != build_dir:
      parser.error('--metal-module-cache must be inside the GN build output')
    make_directories(module_cache)
    command = [
        os.path.join(args.metal_toolchain_path, 'usr/bin/metal'),
        '-fmodules-cache-path=' + module_cache,
    ]
  else:
    sdk = {'mac': 'macosx', 'ios': 'iphoneos', 'ios-simulator': 'iphonesimulator'}[args.platform]
    command = ['xcrun', '-sdk', sdk, 'metal']

  make_directories(os.path.dirname(args.depfile))

  command += [
      # These warnings are from generated code and would make no sense to the
      # GLSL author.
      '-Wno-unused-variable',
      # Both user and system header will be tracked.
      '-MMD',
      # Like -Os (and thus -O2), but reduces code size further.
      '-Oz',
      # Allow aggressive, lossy floating-point optimizations.
      '-ffast-math',
      '-MF',
      args.depfile,
      '-o',
      args.output,
  ]

  if args.debug:
    command += [
        '-g',
        '-frecord-sources',
    ]
  else:
    command += [
        # Record symbols in a separate *.metallibsym file.
        '-frecord-sources=flat',
    ]

  # Select the Metal standard and the minimum supported OS versions.
  # The Metal standard must match the specification in impellerc.
  if args.platform == 'mac':
    command += [
        '--std=macos-metal%s' % args.metal_version,
        '-mmacos-version-min=10.14',
    ]
  elif args.platform == 'ios':
    command += [
        '--std=ios-metal%s' % args.metal_version,
        '-mios-version-min=11.0',
    ]
  elif args.platform == 'ios-simulator':
    command += [
        '--std=ios-metal%s' % args.metal_version,
        '-miphonesimulator-version-min=11.0',
    ]
  else:
    raise 'Unknown target platform'

  command += args.source

  try:
    compiler_options = {}
    if args.metal_toolchain_path:
      env = os.environ.copy()
      env.pop('TOOLCHAINS', None)
      env.pop('SDKROOT', None)
      sdk_path = subprocess.check_output(
          ['/usr/bin/xcrun', '--no-cache', '--sdk', 'macosx', '--show-sdk-path'],
          text=True,
          env=env,
      ).strip()
      if not os.path.isabs(sdk_path):
        parser.error('xcrun did not report an absolute macOS shader SDK path')
      active_sdk = os.path.realpath(sdk_path)
      if active_sdk != args.metal_shader_sdk_path:
        parser.error(f'active macOS shader SDK is {active_sdk}. Expected {args.metal_shader_sdk_path}')
      compiler_options['env'] = {**env, 'SDKROOT': args.metal_shader_sdk_path}
    subprocess.check_output(command, stderr=subprocess.STDOUT, text=True, **compiler_options)
  except subprocess.CalledProcessError as cpe:
    print(cpe.output)
    return cpe.returncode

  return 0


if __name__ == '__main__':
  if sys.platform != 'darwin':
    raise Exception('This script only runs on Mac')
  sys.exit(main())
