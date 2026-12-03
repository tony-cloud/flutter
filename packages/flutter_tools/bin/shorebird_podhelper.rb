# Copyright 2026 The Open Shorebird Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

require 'json'

# CocoaPods generates every build configuration during an ARM64 Release install.
# The protected producer supplies a single framework for their link settings.
def shorebird_macos_release_only?(flutter_root)
  return true if @shorebird_verified_macos_root == flutter_root

  kind = 'darwin-arm64-macos-arm64-interpreter-full'
  root = File.dirname(flutter_root)
  internal = File.join(flutter_root, 'bin', 'internal')
  lock_path = File.join(internal, 'shorebird_dart_sdk.pins')
  metadata = File.join(root, '.shorebird-install')
  scope_path = File.join(metadata, 'local-scope.json')
  authority_path = File.join(metadata, 'cache-authority.json')
  lock = File.file?(lock_path) ? File.binread(lock_path, 16 * 1024 + 1) : ''
  lock_claim = lock.lines.any? { |line| line.strip == "local_scope #{kind}" }
  scope_claim = shorebird_apple_metadata_claim?(scope_path, 'scope', kind, 16 * 1024)
  immutable_claim = shorebird_apple_metadata_claim?(authority_path, 'layout', 'shorebird-apple-immutable-v1', 1024)
  return false unless lock_claim || scope_claim || immutable_claim

  invalid = 'Select the root-owned Apple installation using its enrolled build account.'
  verifier = File.join(internal, 'shorebird_sdk_members.pl')
  info = File.lstat(verifier)
  raise invalid unless info.file? && info.uid == 0 && (info.mode & 0o7777) == 0o644
  paths = [verifier]
  directory = internal
  loop do
    info = File.lstat(directory)
    writable = (info.mode & 0o022) != 0
    sticky_ancestor = !directory.start_with?(root + '/') && directory != root && (info.mode & 0o1000) != 0
    raise invalid unless info.directory? && info.uid == 0 && (!writable || sticky_ancestor)
    paths << directory
    parent = File.dirname(directory)
    break if parent == directory
    directory = parent
  end
  acl = IO.popen(['/bin/ls', '-lde', *paths], &:read)
  replace = /\A\s+\d+: .*\ballow\b.*\b(?:write\w*|append|delete\w*|add_file|add_subdirectory|chown)\b/
  raise invalid unless $?.success? && acl.lines.none? { |line| line =~ replace }

  # This is the same immutable scope and projection check as the public launchers.
  raise invalid unless system('/usr/bin/perl', verifier, root, '--apple', unsetenv_others: true)
  @shorebird_verified_macos_root = flutter_root
  true
rescue SystemCallError
  raise invalid if invalid
  false
end

def shorebird_apple_metadata_claim?(path, field, value, limit)
  return false unless File.file?(path)
  metadata = JSON.parse(File.binread(path, limit + 1))
  metadata.is_a?(Hash) && metadata[field] == value
rescue JSON::ParserError
  false
end
