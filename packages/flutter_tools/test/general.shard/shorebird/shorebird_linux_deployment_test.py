#!/usr/bin/env python3
# Copyright 2026 The Open Shorebird Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tests the installed-runner proof without requiring a root-owned bundle."""

import contextlib
import errno
import hashlib
import io
import os
from pathlib import Path
import stat
import struct
import tempfile
import unittest
from unittest import mock


SOURCE = (Path(__file__).resolve().parents[3] /
          'lib/src/shorebird/shorebird_linux_deployment.dart')
PYTHON = SOURCE.read_text(encoding='utf-8').split("= r'''\n", 1)[1].rsplit("'''", 1)[0]
ADAPTER = {'__name__': 'shorebird_linux_test_fixture'}
exec(compile(PYTHON, str(SOURCE), 'exec'), ADAPTER)
DEFAULT_INTERPRETER = b'/lib64/ld-linux-x86-64.so.2\0'


def runner(interpreter=DEFAULT_INTERPRETER, machine=62):
    data = bytearray(0x300)
    strings = b'\0libflutter_linux_gtk.so\0$ORIGIN/lib\0'
    struct.pack_into('<16sHHIQQQIHHHHHH', data, 0,
                     b'\x7fELF\x02\x01\x01', 3, machine, 1,
                     0x400200, 64, 0, 0, 64, 56, 2 + (interpreter is not None), 0, 0, 0)
    struct.pack_into('<IIQQQQQQ', data, 64, 1, 5, 0, 0x400000, 0, len(data), len(data), 4096)
    struct.pack_into('<IIQQQQQQ', data, 120, 2, 4, 0x180, 0x400180, 0, 80, 80, 8)
    if interpreter is not None:
        struct.pack_into('<IIQQQQQQ', data, 176, 3, 4, 0x140, 0x400140, 0,
                         len(interpreter), len(interpreter), 1)
        data[0x140:0x140 + len(interpreter)] = interpreter
    for index, (tag, value) in enumerate([(5, 0x400200), (10, len(strings)),
                                           (1, 1), (29, strings.index(b'$')), (0, 0)]):
        struct.pack_into('<QQ', data, 0x180 + index * 16, tag, value)
    data[0x200:0x200 + len(strings)] = strings
    return bytes(data)


@contextlib.contextmanager
def open_test_path(path, directory=False):
    fd = os.open(path, os.O_RDONLY | (os.O_DIRECTORY if directory else 0))
    try:
        yield fd
    finally:
        os.close(fd)


@contextlib.contextmanager
def reopen_test_path(fd, directory=False):
    del directory
    duplicate = os.dup(fd)
    try:
        yield duplicate
    finally:
        os.close(duplicate)


class InstalledRunnerTest(unittest.TestCase):
    def test_matching_linker_per_supported_arch(self):
        for arch, machine, interpreter in [
            ('x86_64', 62, DEFAULT_INTERPRETER),
            ('aarch64', 183, b'/lib/ld-linux-aarch64.so.1\0'),
        ]:
            with self.subTest(arch=arch):
                valid = runner(interpreter=interpreter, machine=machine)
                ADAPTER['reads_standard_flutter_library'](io.BytesIO(valid), arch)

    def test_refuses_a_shared_object_without_an_interpreter(self):
        with self.assertRaisesRegex(ValueError, 'standard GNU runner interpreter'):
            ADAPTER['reads_standard_flutter_library'](io.BytesIO(runner(interpreter=None)), 'x86_64')

    def test_refuses_custom_and_wrong_arch_interpreters(self):
        for interpreter in (b'/lib64/ld-custom-x86-64.so.2\0', b'/lib/ld-linux-aarch64.so.1\0'):
            with self.subTest(interpreter=interpreter):
                with self.assertRaisesRegex(ValueError, 'Unsupported runner interpreter'):
                    ADAPTER['reads_standard_flutter_library'](io.BytesIO(runner(interpreter)), 'x86_64')

    def test_refuses_runner_without_effective_execute_access(self):
        def deny_exec(number, fd, path, mode, flags):
            self.assertEqual(number, 439)  # faccessat2
            self.assertEqual(stat.S_IMODE(os.fstat(fd).st_mode), 0o744)
            self.assertEqual(path.value, b'')
            self.assertEqual(mode, os.X_OK)
            self.assertEqual(flags, 0x1200)  # AT_EMPTY_PATH | AT_EACCESS
            return -errno.EACCES

        with tempfile.TemporaryDirectory() as root:
            executable = Path(root) / 'runner'
            executable.write_bytes(runner())
            executable.chmod(0o744)
            with mock.patch.dict(ADAPTER, protected_path=open_test_path,
                                 reopen=reopen_test_path, LIBC=mock.Mock(syscall=deny_exec)):
                with self.assertRaisesRegex(ValueError, 'cannot execute the runner'):
                    ADAPTER['verify_runner'](root, 'x86_64')

    def test_hashes_checked_runner_handle_and_refuses_path_replacement(self):
        with tempfile.TemporaryDirectory() as root:
            executable = Path(root) / 'runner'
            replacement = Path(root) / 'replacement'
            original = runner()
            executable.write_bytes(original)
            executable.chmod(0o755)
            replacement.write_bytes(runner(b'/lib64/ld-custom-x86-64.so.2\0'))
            reads_library = ADAPTER['reads_standard_flutter_library']
            hash_opened = ADAPTER['sha256_opened']

            def replace_path_after_linkage(handle, arch):
                reads_library(handle, arch)
                os.replace(replacement, executable)

            def inspect_hash(handle):
                digest = hash_opened(handle)
                self.assertEqual(digest, hashlib.sha256(original).hexdigest())
                self.assertNotEqual(digest, hashlib.sha256(executable.read_bytes()).hexdigest())
                return digest

            with mock.patch.dict(ADAPTER, protected_path=open_test_path, reopen=reopen_test_path,
                                 require_can_execute=lambda _: None,
                                 reads_standard_flutter_library=replace_path_after_linkage,
                                 sha256_opened=inspect_hash):
                with self.assertRaisesRegex(ValueError, 'Filesystem object changed'):
                    ADAPTER['verify_runner'](root, 'x86_64')


if __name__ == '__main__':
    unittest.main()
