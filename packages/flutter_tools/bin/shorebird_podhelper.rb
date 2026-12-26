# Copyright 2026 The Open Shorebird Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

require 'json'

def shorebird_apple_mounts_valid?(paths)
  # Keep the probe in sync with the shell, Dart and Perl consumers.
  probe = <<'PERL'
sub read_boot_mount {
    my ($path) = @_;
    my $buffer = "\0" x 2168;
    CORE::syscall(345, $path, $buffer) == 0 or die "Cannot inspect Apple mount\n";
    my ($owner, $flags, $extended) = map { unpack("L", substr($buffer, $_, 4)) } (56, 64, 2136);
    substr($buffer, 72, 5) eq "apfs\0" && $owner == 0 &&
        ($flags & 0x1000) && !($flags & 0x200000) or die "Invalid Apple mount\n";
    return [substr($buffer, 48, 8), $flags, $extended];
}

sub boot_mounts {
    $^O eq "darwin" && length(pack("J", 0)) == 8 or die "Unsupported Apple mount layout\n";
    my $system = read_boot_mount("/");
    my $data = read_boot_mount("/System/Volumes/Data");
    ($system->[1] & 0x4001) == 0x4001 && ($data->[2] & 1) && $system->[0] ne $data->[0]
        or die "Cannot identify the Apple boot mounts\n";
    return ($system->[0], $data->[0]);
}

sub require_boot_mount {
    my ($role, $path, $system, $data) = @_;
    ($role eq "D" || $role eq "A") && $path =~ m{\A(/[^\x00]*)\z}
        or die "Invalid Apple mount path\n";
    $path = $1;
    $path eq "/" || ($path !~ m{//|/\.\.?(?:/|\z)|/\z}) or die "Invalid Apple mount path\n";
    my @info = lstat($path);
    @info && (-d _ || ($role eq "D" && -f _)) or die "Invalid Apple mount object: $path\n";
    my $mount = read_boot_mount($path);
    ($mount->[0] eq $data && ($mount->[2] & 1)) ||
        ($role eq "A" && $mount->[0] eq $system && ($mount->[1] & 0x4001) == 0x4001)
        or die "Apple path is outside the boot Data volume: $path\n";
}

@ARGV && @ARGV % 2 == 0 or die "Missing Apple mount paths\n";
my @mounts = boot_mounts();
while (@ARGV) {
    require_boot_mount(shift @ARGV, shift @ARGV, @mounts);
}
PERL
  output = IO.popen(['/usr/bin/env', '-i', 'LC_ALL=C', '/usr/bin/perl', '-T', '-e', probe, '--', *paths], &:read)
  $?.success? && output.empty?
end

# Check the image before codesign so a writable copy cannot replace the CLI.
def shorebird_signed_apple_mount?(mount, paths)
  probe = <<'PERL'
my $mount = shift @ARGV;
$^O eq "darwin" && length(pack("J", 0)) == 8 && $> && $> == $< or die "Invalid Apple host\n";
my $device;
for my $argument (@ARGV) {
    my ($path) = $argument =~ m{\A(/[^\x00]*)\z} or die "Invalid signed Apple path\n";
    my @info = lstat $path;
    @info && (-d _ || -f _) or die "Invalid signed Apple path\n";
    $device //= $info[0];
    my $buffer = "\0" x 2168;
    CORE::syscall(345, $path, $buffer) == 0 or die "Cannot inspect signed Apple mount\n";
    my $flags = unpack("L", substr($buffer, 64, 4));
    $device == $info[0] && substr($buffer, 72, 5) eq "apfs\0" && ($flags & 0x201001) == 0x1001 &&
        unpack("Z*", substr($buffer, 88, 1024)) eq $mount or die "Invalid signed Apple mount\n";
}
PERL
  system('/usr/bin/env', '-i', 'LC_ALL=C', '/usr/bin/perl', '-T', '-e', probe, '--',
         mount, *paths, unsetenv_others: true)
end

def shorebird_signed_apple_valid?(identity, root, platform, framework)
  return false unless identity =~ /\A[0-9A-F]{40}\z/ && root =~ %r{\A/.+/[a-f0-9]{64}/darwin-arm64\z}
  mount = File.dirname(File.dirname(root))
  cli = File.join(mount, 'shorebird')
  return false unless File.lstat(cli).file? && File.lstat(cli).nlink == 1 && File.executable?(cli)
  paths = [cli, mount, File.dirname(root), root, framework]
  return false unless paths.all? { |path| File.realpath(path) == path } && shorebird_signed_apple_mount?(mount, paths)

  # Each pod target calls this hook. Keep the verified image open and recheck
  # its mount and file identity before reusing the result for the same paths.
  previous = @shorebird_signed_apple_cli
  if previous && @shorebird_signed_apple_paths == paths && File.identical?(previous, cli) && previous.pread(1, 0).bytesize == 1
    return true
  end
  previous.close if previous
  @shorebird_signed_apple_cli = nil
  requirement = 'anchor apple generic and identifier "org.open-shorebird.signed-' + platform.to_s + '-cli" and ' \
                'certificate leaf[subject.OU] = "43FN6K7B4C" and certificate 1[field.1.2.840.113635.100.6.2.6] exists and ' \
                'certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf = H"' + identity + '"'
  opened = File.open(cli, 'rb')
  return false unless system('/usr/bin/env', '-i', 'LC_ALL=C', '/usr/bin/codesign', '--verify', '--strict',
                             '-R', '=' + requirement, cli, unsetenv_others: true)
  return false unless File.identical?(opened, cli) &&
                      system('/usr/bin/env', '-i', 'LC_ALL=C', cli, '--verify-install', root, framework,
                             unsetenv_others: true)
  return false unless File.identical?(opened, cli)
  @shorebird_signed_apple_paths = paths
  @shorebird_signed_apple_cli = opened
  true
ensure
  opened.close if opened && opened != @shorebird_signed_apple_cli
end

# CocoaPods generates every build configuration during an ARM64 Release install.
# The protected producer supplies a single framework for their link settings.
def shorebird_apple_release_only?(flutter_root, platform)
  invalid = 'Select the root-owned Apple installation using its enrolled build account.'
  identity = '__SHOREBIRD_SIGNED_IOS_IDENTITY__'
  signed_claim = identity =~ /\A[0-9A-F]{40}\z/
  managed_root = ENV['SHOREBIRD_MANAGED_FLUTTER_ROOT']
  raise invalid if managed_root && managed_root != flutter_root

  scopes = {macos: 'darwin-arm64-macos-arm64-interpreter-full', ios: 'darwin-arm64-ios-arm64-aot-link'}
  kind = scopes.fetch(platform)
  root = File.dirname(flutter_root)
  internal = File.join(flutter_root, 'bin', 'internal')
  lock_path = File.join(internal, 'shorebird_dart_sdk.pins')
  metadata = File.join(root, '.shorebird-install')
  scope_path = File.join(metadata, 'local-scope.json')
  authority_path = File.join(metadata, 'cache-authority.json')
  lock = File.file?(lock_path) ? File.binread(lock_path, 16 * 1024 + 1) : ''
  lock_claim = lock.lines.any? { |line| scopes.values.any? { |value| line.strip == "local_scope #{value}" } }
  scope_claim = scopes.values.any? { |value| shorebird_apple_metadata_claim?(scope_path, 'scope', value, 16 * 1024) }
  immutable_claim = shorebird_apple_metadata_claim?(authority_path, 'layout', 'shorebird-apple-immutable-v1', 1024)
  layout = "shorebird-apple-signed-#{platform}-v1"
  record = File.join(metadata, "signed-#{platform}.json")
  layout_path = File.join(flutter_root, 'bin', 'cache', 'shorebird', 'layout')
  signed_claim ||= scopes.keys.any? do |target|
    marker = File.join(metadata, "signed-#{target}.json")
    label = "shorebird-apple-signed-#{target}-v1"
    File.exist?(marker) || File.symlink?(marker) ||
      shorebird_apple_metadata_claim?(authority_path, 'layout', label, 1024) ||
      (File.file?(layout_path) && File.binread(layout_path, 1025).include?(label))
  end
  return false unless signed_claim || lock_claim || scope_claim || immutable_claim || managed_root

  protected_install = true
  raise invalid unless lock.lines.map(&:strip).grep(/\Alocal_scope\s/) == ["local_scope #{kind}"]
  engine = File.join(flutter_root, 'bin', 'cache', 'artifacts', 'engine')
  framework = if platform == :ios
                File.join(engine, 'ios-release', 'Flutter.xcframework', 'ios-arm64', 'Flutter.framework', 'Flutter')
              else
                File.join(engine, 'darwin-x64-release', 'FlutterMacOS.xcframework', 'macos-arm64',
                          'FlutterMacOS.framework', 'Versions', 'A', 'FlutterMacOS')
              end
  if signed_claim
    invalid = 'Select the verified read-only Shorebird Apple installation.'
    conflict = File.join(metadata, platform == :ios ? 'signed-macos.json' : 'signed-ios.json')
    raise invalid if File.exist?(conflict) || File.symlink?(conflict)
    authority = %({"build_uid":#{Process.uid},"layout":"#{layout}","schema_version":1})
    raise invalid unless File.lstat(record).file? &&
                         File.binread(layout_path, 1025) == layout + "\n" &&
                         File.binread(authority_path, 1025) == authority &&
                         shorebird_signed_apple_valid?(identity, root, platform, framework)
    return true
  end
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

  # The selected verifier is protected only after the caller checks its mount.
  inputs = [lock_path, scope_path, authority_path, metadata, verifier]
  inputs << framework
  inputs.each do |path|
    directory = File.dirname(path)
    until paths.include?(directory)
      paths << directory
      directory = File.dirname(directory)
    end
  end
  mount_paths = (inputs + paths).uniq.flat_map do |path|
    [path == root || path.start_with?(root + '/') ? 'D' : 'A', path]
  end
  unless shorebird_apple_mounts_valid?(mount_paths)
    raise 'Select a protected Apple installation on the boot Data volume.'
  end

  slot = File.lstat(root)
  verifier_info = File.lstat(verifier)
  key = [flutter_root, platform, slot.dev, slot.ino, verifier_info.dev, verifier_info.ino]
  return true if @shorebird_verified_apple_installation == key

  verified = system('/usr/bin/env', '-i', 'LC_ALL=C', '/usr/bin/perl', verifier, root, '--apple',
                    unsetenv_others: true)
  raise invalid unless verified
  @shorebird_verified_apple_installation = key
  true
rescue SystemCallError
  raise invalid if protected_install || managed_root || signed_claim || lock_claim || scope_claim || immutable_claim
  false
end

def shorebird_apple_metadata_claim?(path, field, value, limit)
  return false unless File.file?(path)
  metadata = JSON.parse(File.binread(path, limit + 1))
  metadata.is_a?(Hash) && metadata[field] == value
rescue JSON::ParserError
  false
end
