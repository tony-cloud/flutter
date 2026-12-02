// Copyright 2026 The Open Shorebird Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

/// The protected deployment adapter passed directly to isolated system Python.
/// Embedding it in the Flutter tool binds the executed program to the loaded
/// tool code. No helper file is opened from the project, cache or install tree.
const shorebirdLinuxDeploymentScript = r'''
"""Verify the root-owned installer enrollment and hash the opened objects."""

import argparse
import contextlib
import ctypes
import errno
import hashlib
import json
import os
import platform
import re
import stat
import struct
import sys


RECEIPTS = '/etc/shorebird/deployments.d'
YAML = 'data/flutter_assets/shorebird.yaml'
ENGINE = 'lib/libflutter_linux_gtk.so'
AOT = 'lib/libapp.so'
VERSION = 'data/flutter_assets/version.json'
STRICT = 0x01 | 0x02 | 0x04
INITIAL_USER_NS = 'user:[4026531837]'
PROC_MAGIC = 0x9FA0
HEADER_SIZE = 64
RECEIPT_LIMIT = 4096
GNU_INTERPRETERS = {
    'aarch64': b'/lib/ld-linux-aarch64.so.1\0',
    'x86_64': b'/lib64/ld-linux-x86-64.so.2\0',
}
AT_EMPTY_PATH_EACCESS = 0x1000 | 0x200



class OpenHow(ctypes.Structure):
    _fields_ = [
        ('flags', ctypes.c_uint64),
        ('mode', ctypes.c_uint64),
        ('resolve', ctypes.c_uint64),
    ]


LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.syscall.restype = ctypes.c_long


def require(condition, description):
    if not condition:
        raise ValueError(description)


def open_relative(directory, name, flags, resolve=STRICT):
    how = OpenHow(flags | os.O_CLOEXEC, 0, resolve)
    fd = LIBC.syscall(437, directory, ctypes.c_char_p(os.fsencode(name)),
                      ctypes.byref(how), ctypes.c_size_t(ctypes.sizeof(how)))
    if fd < 0:
        raise OSError(ctypes.get_errno(), 'Cannot open a protected component')
    return fd


@contextlib.contextmanager
def closing_fd(fd):
    try:
        yield fd
    finally:
        os.close(fd)


@contextlib.contextmanager
def proc_alias(name):
    with closing_fd(os.open('/proc', os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)) as proc:
        stats = (ctypes.c_long * 64)()
        require(LIBC.fstatfs(proc, ctypes.byref(stats)) == 0 and stats[0] == PROC_MAGIC and
                os.fstat(proc).st_ino == 1, 'An anchored Linux procfs is unavailable')
        # BENEATH | NO_MAGICLINKS | NO_XDEV. self/thread-self are ordinary
        # kernel-created relative links into the anchored proc directory.
        with closing_fd(open_relative(proc, name, os.O_PATH | os.O_DIRECTORY,
                                      0x08 | 0x02 | 0x01)) as alias:
            yield alias


@contextlib.contextmanager
def proc_file(directory, name):
    with os.fdopen(open_relative(directory, name, os.O_RDONLY), 'rb') as handle:
        yield handle


@contextlib.contextmanager
def proc_link(directory, name):
    with closing_fd(open_relative(directory, name, os.O_PATH | os.O_NOFOLLOW)) as link:
        require(stat.S_ISLNK(os.fstat(link).st_mode), 'Expected a pinned procfs link')
        yield link


def check_credentials():
    with proc_alias('thread-self') as thread:
        with closing_fd(open_relative(thread, 'ns', os.O_PATH | os.O_DIRECTORY)) as namespaces:
            with proc_link(namespaces, 'user') as user:
                require(os.readlink('', dir_fd=user) == INITIAL_USER_NS,
                        'The app identity must use the initial system user namespace')
        with proc_file(thread, 'status') as status:
            fields = dict(line.split(':', 1) for line in status.read(128 * 1024).decode('ascii').splitlines()
                          if ':' in line)
    uids = fields['Uid'].split()
    require(len(uids) == 4 and all(int(uid) > 0 for uid in uids) and
            int(fields['CapPrm'], 16) == 0,
            'Run under the intended non-root app identity without capabilities')


def inode(info):
    return (os.major(info.st_dev), os.minor(info.st_dev), info.st_ino)


def check_interpreter_image():
    with proc_alias('self') as process:
        with proc_link(process, 'exe') as executable:
            path = canonical_path(os.readlink('', dir_fd=executable))
        with proc_file(process, 'auxv') as auxv:
            pairs = struct.iter_unpack('=QQ', auxv.read(4096))
            phdr = next((value for tag, value in pairs if tag == 3 and value), None)
        require(phdr is not None, 'Cannot determine the interpreter program headers')
        with proc_file(process, 'maps') as maps:
            for line in maps:
                fields = line.rstrip(b'\n').split(None, 5)
                low, high = (int(value, 16) for value in fields[0].split(b'-'))
                if low <= phdr < high:
                    require(len(fields) == 6 and os.fsdecode(fields[5]) == path,
                            'Interpreter mapping and executable path differ')
                    device = tuple(int(value, 16) for value in fields[3].split(b':'))
                    with protected_path(path) as opened:
                        require(inode(os.fstat(opened)) == (*device, int(fields[4])),
                                'The system interpreter does not match its protected mapped inode')
                    return
        raise ValueError('The interpreter program headers are not file backed')


def canonical_path(path):
    require(path.startswith('/') and not path.endswith(' (deleted)') and
            all(component not in {'', '.', '..'} for component in path[1:].split('/')) and
            not re.search(r'[\\\x00-\x1f\x7f]', path), 'Expected a canonical absolute path')
    return path


def check_protected(fd, directory):
    info = os.fstat(fd)
    require((stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)) and
            info.st_uid == 0 and info.st_mode & 0o022 == 0,
            'Deployment objects and ancestors must be root owned and protected')
    # Linux faccessat2(AT_EMPTY_PATH | AT_EACCESS) evaluates ACLs and the
    # effective app identity on the opened object.
    ctypes.set_errno(0)
    result = LIBC.syscall(439, fd, ctypes.c_char_p(b''), os.W_OK, AT_EMPTY_PATH_EACCESS)
    require(result == -1 and ctypes.get_errno() in {errno.EACCES, errno.EROFS},
            'Cannot establish effective write protection')
    return info


@contextlib.contextmanager
def protected_path(path, directory=False):
    components = canonical_path(path)[1:].split('/')
    current = os.open('/', os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        check_protected(current, True)
        for index, name in enumerate(components):
            is_directory = index < len(components) - 1 or directory
            flags = os.O_PATH | os.O_CLOEXEC
            if is_directory:
                flags |= os.O_DIRECTORY
            fd = open_relative(current, name, flags)
            os.close(current)
            current = fd
            check_protected(current, is_directory)
        yield current
    finally:
        os.close(current)


def fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_uid, info.st_gid,
            info.st_mtime_ns, info.st_ctime_ns)


@contextlib.contextmanager
def reopen(fd, directory=False):
    with proc_alias('thread-self') as thread:
        with closing_fd(open_relative(thread, 'fd', os.O_PATH | os.O_DIRECTORY)) as descriptors:
            descriptor = str(fd)
            with proc_link(descriptors, descriptor):
                flags = os.O_RDONLY | os.O_NONBLOCK | (os.O_DIRECTORY if directory else 0)
                with closing_fd(open_relative(descriptors, descriptor, flags, 0)) as reopened:
                    require(inode(os.fstat(fd)) == inode(os.fstat(reopened)),
                            'The inspected filesystem object changed')
                    yield reopened


@contextlib.contextmanager
def readable(app_path):
    with protected_path(app_path) as fd:
        original = fingerprint(os.fstat(fd))
        with reopen(fd) as reader:
            with os.fdopen(os.dup(reader), 'rb') as handle:
                yield handle
                require(fingerprint(os.fstat(handle.fileno())) == original,
                        'Filesystem object changed while reading')
            with protected_path(app_path) as current:
                require(fingerprint(os.fstat(current)) == original,
                        'Filesystem object changed during verification')


def strict_object(pairs):
    value = dict(pairs)
    require(len(pairs) == len(value), 'Duplicate enrollment receipt field')
    return value


def enrollment(root, digest):
    receipt = f'{RECEIPTS}/{digest}.json'
    require(not root.startswith(RECEIPTS + '/') and not RECEIPTS.startswith(root + '/') and
            root != RECEIPTS, 'The enrollment receipt must be outside the installation')
    with readable(receipt) as handle:
        contents = handle.read(RECEIPT_LIMIT + 1)
        require(len(contents) <= RECEIPT_LIMIT, 'Enrollment receipt is too large')
        record = json.loads(contents.decode('utf-8'), object_pairs_hook=strict_object)
        require(record == {'install_root': root, 'manifest_sha256': digest},
                'The enrollment receipt does not match the installation and manifest')
    return receipt


def executable_header(header, arch):
    return (len(header) == HEADER_SIZE and header[:7] == b'\x7fELF\x02\x01\x01' and
            struct.unpack_from('<H', header, 16)[0] in {2, 3} and
            struct.unpack_from('<H', header, 18)[0] == {'aarch64': 183, 'x86_64': 62}[arch])


def reads_standard_flutter_library(handle, arch):
    # Verify the standard glibc loader for this ABI as well as the Flutter
    # dependency and its $ORIGIN/lib resolution path.
    head = handle.read(HEADER_SIZE)
    offset = struct.unpack_from('<Q', head, 32)[0]
    stride, count = struct.unpack_from('<HH', head, 54)
    require(stride == 56 and 0 < count <= 256, 'Invalid runner program headers')
    handle.seek(offset)
    segments = [struct.unpack('<IIQQQQQQ', handle.read(stride)) for _ in range(count)]
    interpreters = [entry for entry in segments if entry[0] == 3]  # PT_INTERP
    require(len(interpreters) == 1, 'Expected one standard GNU runner interpreter')
    _, _, offset, _, _, size, _, _ = interpreters[0]
    interpreter = GNU_INTERPRETERS[arch]
    require(size == len(interpreter), 'Unsupported runner interpreter')
    handle.seek(offset)
    require(handle.read(size) == interpreter, 'Unsupported runner interpreter')

    dynamic = [entry for entry in segments if entry[0] == 2]
    require(len(dynamic) == 1, 'Expected one runner dynamic table')
    _, _, offset, _, _, size, _, _ = dynamic[0]
    require(0 < size <= 64 * 1024 and size % 16 == 0, 'Invalid runner dynamic table')
    handle.seek(offset)
    tags = {}
    for kind, value in struct.iter_unpack('<QQ', handle.read(size)):
        if kind == 0:
            break
        tags.setdefault(kind, []).append(value)
    strings, = tags.get(5, [])  # DT_STRTAB
    length, = tags.get(10, [])  # DT_STRSZ
    require(0 < length <= 1024 * 1024, 'Invalid runner dynamic string table')
    loads = [entry for entry in segments if entry[0] == 1 and
             entry[3] <= strings and strings + length <= entry[3] + entry[5]]
    require(len(loads) == 1, 'Invalid runner string table mapping')
    _, _, offset, address, _, _, _, _ = loads[0]
    handle.seek(offset + strings - address)
    string_table = handle.read(length)
    require(len(string_table) == length, 'Truncated runner string table')

    def cstring(index):
        require(0 <= index < len(string_table), 'Invalid runner string offset')
        end = string_table.find(b'\0', index)
        require(end >= 0, 'Unterminated runner string')
        return string_table[index:end]

    needed = [cstring(index) for index in tags.get(1, [])]  # DT_NEEDED
    runpath = tags.get(29, [])  # DT_RUNPATH
    rpath = tags.get(15, [])  # DT_RPATH
    require(len(runpath) + len(rpath) == 1 and
            cstring((runpath or rpath)[0]) == b'$ORIGIN/lib' and
            needed.count(b'libflutter_linux_gtk.so') == 1 and
            not any(b'/' in name for name in needed),
            'The runner does not declare the standard Flutter loader linkage')


def require_can_execute(handle):
    result = LIBC.syscall(439, handle.fileno(), ctypes.c_char_p(b''), os.X_OK,
                          AT_EMPTY_PATH_EACCESS)
    require(result == 0, 'The intended app identity cannot execute the runner')


def sha256_opened(handle):
    handle.seek(0)
    digest = hashlib.sha256()
    for chunk in iter(lambda: handle.read(1024 * 1024), b''):
        digest.update(chunk)
    return digest.hexdigest()


def verify_runner(root, arch):
    runners = []
    with protected_path(root, directory=True) as fd:
        with reopen(fd, directory=True) as scan:
            with os.scandir(scan) as entries:
                for entry in entries:
                    if entry.is_file(follow_symlinks=False) and entry.stat().st_mode & 0o111:
                        with readable(f'{root}/{entry.name}') as handle:
                            header = handle.read(HEADER_SIZE)
                            if header.startswith(b'\x7fELF'):
                                require(executable_header(header, arch), 'Runner has the wrong ELF ABI')
                                require_can_execute(handle)
                                handle.seek(0)
                                reads_standard_flutter_library(handle, arch)
                                runners.append((entry.name, sha256_opened(handle)))
    require(len(runners) == 1, 'Expected one protected top-level ELF Flutter runner')
    return runners[0]


def sha256(path, optional=False):
    try:
        with readable(path) as handle:
            return sha256_opened(handle)
    except OSError as error:
        if optional and error.errno == errno.ENOENT:
            return None
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('install_root')
    parser.add_argument('manifest_sha256')
    parser.add_argument('arch', choices=['aarch64', 'x86_64'])
    parser.add_argument('--require-scope', action='store_true')
    options = parser.parse_args()
    require(sys.platform == 'linux' and platform.machine() in {'x86_64', 'aarch64'},
            'A Linux x64 or ARM64 host is required')
    check_credentials()
    check_interpreter_image()
    digest = options.manifest_sha256
    require(re.fullmatch(r'[0-9a-f]{64}', digest), 'Invalid recorded manifest digest')
    root = canonical_path(options.install_root)
    receipt = enrollment(root, digest)
    runner, runner_digest = verify_runner(root, options.arch)
    scope = f'data/flutter_assets/shorebird_release_scope_linux_{options.arch}.json'
    files = {entry: sha256(f'{root}/{entry}') for entry in (ENGINE, YAML, AOT, VERSION)}
    files[runner] = runner_digest
    scope_digest = sha256(f'{root}/{scope}', optional=not options.require_scope)
    if scope_digest is not None:
        files[scope] = scope_digest
    enrollment(root, digest)
    print(json.dumps({'runner': runner, 'receipt': receipt, 'files': files}, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, struct.error) as error:
        print(f'Linux deployment verification failed: {error}', file=sys.stderr)
        sys.exit(1)
''';
