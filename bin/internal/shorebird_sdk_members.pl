# Copyright 2026 The Open Shorebird Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

use strict;
use warnings;
use Digest::SHA;
use File::Find;
use JSON::PP;

sub fail { die "Shorebird installed members: $_[0]\n"; }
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

my ($root, @scope_pins) = @ARGV;
my $manifest = '.shorebird-install/members.tsv';
my %apple_targets = (
    'darwin-arm64-macos-arm64-interpreter-full' => 'macos-arm64',
    'darwin-arm64-ios-arm64-aot-link' => 'ios-arm64',
);
# The native launcher authenticates the verifier and supplies the inventory
# pin. This private entry point never starts the launcher or reads an env pin.
my %signed_scopes = (
    ios => 'darwin-arm64-ios-arm64-aot-link',
    macos => 'darwin-arm64-macos-arm64-interpreter-full',
);
my ($platform) = ($scope_pins[0] // '') =~ /\A--signed-(ios|macos)\z/;
my $signed_apple = defined $platform;
my $target_name = $signed_apple && $platform eq 'macos' ? 'macOS' : 'iOS';
my $signed_layout = $signed_apple ? "shorebird-apple-signed-$platform-v1" : undef;
my $signed_record = $signed_apple ? ".shorebird-install/signed-$platform.json" : undef;
for my $kind (keys %signed_scopes) {
    next if $signed_apple && $kind eq $platform;
    my $other = "$root/.shorebird-install/signed-$kind.json";
    fail('Unexpected signed Apple deployment. Use the matching signed launcher.') if -e $other || -l $other;
}
my ($signed_device, $signed_mount, $members_pin);
if ($signed_apple) {
    @scope_pins == 2 && $scope_pins[1] =~ /\A[0-9a-f]{64}\z/ or fail("Missing signed $target_name member pin.");
    $members_pin = $scope_pins[1];
}

sub signed_apfs_mount {
    my ($path, $readonly) = @_;
    my $buffer = "\0" x 2168;
    CORE::syscall(345, $path, $buffer) == 0 or fail("Cannot inspect signed $target_name mount.");
    my $flags = unpack("L", substr($buffer, 64, 4));
    substr($buffer, 72, 5) eq "apfs\0" && ($flags & 0x201001) == (0x1000 | $readonly)
        or fail("Invalid signed $target_name mount.");
    return unpack("Z*", substr($buffer, 88, 1024));
}

sub signed_directory {
    my ($path) = @_;
    $path =~ m{\A/} && $path !~ m{//|/\.\.?(?:/|\z)|/\z|[\x00-\x1f]}
        or fail("Noncanonical signed $target_name directory.");
    my $part = '';
    for my $component (split m{/}, substr($path, 1)) {
        $part .= "/$component";
        -d $part && !-l $part or fail("Invalid signed $target_name directory $part.");
    }
}

sub signed_image {
    $^O eq 'darwin' && length(pack("J", 0)) == 8 && $> && $> == $<
        or fail('Use a non-root native Apple build account.');
    $root =~ m{\A(/.+)/[a-f0-9]{64}/darwin-arm64\z} or fail("Invalid signed $target_name root.");
    $signed_mount = $1;
    signed_directory($root);
    signed_apfs_mount($root, 1) eq $signed_mount or fail("Unexpected signed $target_name mount point.");
    $signed_device = (lstat $root)[0];
    for my $path ($signed_mount, "$signed_mount/shorebird", $root, "$root/.shorebird-install", "$root/$manifest") {
        my @info = lstat $path;
        my $file = $path eq "$root/$manifest" || $path eq "$signed_mount/shorebird";
        @info && $info[0] == $signed_device && ($file ? -f _ && $info[3] == 1 : -d _)
            or fail("Invalid signed $target_name endpoint $path.");
        if ($path eq $root || $path eq "$root/$manifest") {
            $info[4] == $> && ($info[2] & 07777) == ($file ? 0444 : 0555)
                or fail("Invalid protected signed $target_name endpoint $path.");
        }
    }
}

my $direct_apple = $signed_apple || (@scope_pins == 1 && $scope_pins[0] eq '--apple');
my $apple = $direct_apple || (@scope_pins == 13 && exists $apple_targets{$scope_pins[-1]});
my @boot_mounts;
my @ancestor_acl_paths;
sub require_apple_endpoint {
    my ($path) = @_;
    if ($signed_apple) {
        my $parent = $path;
        $parent =~ s{/[^/]+\z}{};
        signed_directory($parent);
        my @info = lstat $path;
        @info && -f _ && $info[0] == $signed_device && $info[3] == 1 or fail("Invalid signed $target_name pin $path.");
        return;
    }
    while ($path ne $root) {
        require_boot_mount('D', $path, @boot_mounts);
        $path =~ s{/[^/]+\z}{} or fail('Invalid Apple installation path.');
    }
}

if ($apple) {
    open my $uname, '-|', '/usr/bin/uname', '-m' or fail('Cannot check Apple process architecture.');
    my $arch = <$uname>;
    close $uname && defined($arch) && $arch eq "arm64\n" or fail('Use a native Darwin arm64 process.');
    signed_image() if $signed_apple;
}
if ($apple && !$signed_apple) {
    @boot_mounts = boot_mounts();
    require_boot_mount('D', $root, @boot_mounts);
    my $parent = $root;
    while ($parent =~ s{/[^/]+\z}{}) {
        my $path = $parent || '/';
        require_boot_mount('A', $path, @boot_mounts);
        my @info = lstat $path;
        @info && -d _ && $info[4] == 0 && (!($info[2] & 0022) || ($info[2] & 01000))
            or fail('Unprotected ancestor of the Apple managed installation.');
        push @ancestor_acl_paths, $path;
    }
    require_apple_endpoint("$root/$manifest");
}

if ($direct_apple) {
    # Direct consumers derive the same inputs as the public bootstrap launcher.
    my $internal = "$root/flutter/bin/internal";
    require_apple_endpoint("$internal/shorebird_dart_sdk.pins");
    require_apple_endpoint("$internal/toolchain_security.json");
    -s "$internal/shorebird_dart_sdk.pins" && -s _ <= 16384 &&
        -s "$internal/toolchain_security.json" && -s _ <= 16384 or fail('Missing or oversized Apple pins.');
    open my $lock, '<:raw', "$internal/shorebird_dart_sdk.pins" or fail('Missing Apple SDK lock.');
    my (%fields, @sdk);
    while (my $line = <$lock>) {
        next if $line =~ /\A(?:#.*|\s*)\n?\z/;
        if ($line =~ /\Aasset dart-sdk-darwin-arm64\.zip ([a-f0-9]{64}) ([1-9][0-9]*) ([a-f0-9]{64}) ([1-9][0-9]*)\n\z/) {
            @sdk == 0 or fail('Duplicate Apple SDK archive pin.');
            @sdk = ($1, $2, $3, $4);
        } else {
            $line =~ /\A([a-z0-9_]+) ([^\s]+)\n\z/ && !exists $fields{$1} or fail('Invalid Apple SDK lock.');
            $fields{$1} = $2;
        }
    }
    close $lock;
    my @keys = qw(schema contract_version engine_revision dart_sdk_revision upstream_engine_revision catalog_sha256
        toolchain_id security_profile diversification_profile_id local_scope local_scope_sha256);
    @sdk == 4 && keys(%fields) == @keys && !grep { !exists $fields{$_} } @keys
        or fail('Incomplete Apple SDK lock.');
    $fields{schema} eq 'open-shorebird.dart-sdk-lock' && $fields{contract_version} eq '3' &&
        exists $apple_targets{$fields{local_scope}} && $fields{security_profile} eq 'hardened' &&
        $fields{diversification_profile_id} eq 'none' or fail('Invalid Apple SDK lock scope.');
    if ($signed_apple) {
        $fields{local_scope} eq $signed_scopes{$platform} &&
            $fields{toolchain_id} =~ /\Asha256:([a-f0-9]{64})\z/ && $root eq "$signed_mount/$1/darwin-arm64" &&
            !grep { $fields{$_} !~ /\A[a-f0-9]{40}\z/ } qw(engine_revision upstream_engine_revision dart_sdk_revision)
            or fail("Invalid signed $target_name SDK scope or identity.");
    }
    open my $config, '<:raw', "$internal/toolchain_security.json" or fail('Missing Apple toolchain descriptor.');
    my $text = do { local $/; <$config> };
    close $config;
    my $descriptor = JSON::PP->new->utf8(1)->decode($text);
    ref($descriptor) eq 'HASH' && $descriptor->{schema} eq 'open-shorebird.toolchain-security' &&
        $descriptor->{contract_version} == 2 && $descriptor->{security_profile} eq 'hardened' &&
        !$descriptor->{development_exceptions} && $descriptor->{toolchain_id} eq $fields{toolchain_id} &&
        $descriptor->{release_root} =~ /\A[A-Za-z0-9+\/=]+\z/ &&
        $descriptor->{min_delegations_version} =~ /\A[1-9][0-9]*\z/ or fail('Invalid Apple toolchain descriptor.');
    @scope_pins = (@fields{qw(local_scope_sha256 toolchain_id catalog_sha256 engine_revision upstream_engine_revision dart_sdk_revision)},
        @$descriptor{qw(release_root min_delegations_version)}, @sdk, $fields{local_scope});
}
my $state = 'flutter/bin/cache/shorebird/state';
if (!$apple && -e "$root/.shorebird-install/cache-authority.json") {
    open my $authority, '<:raw', "$root/.shorebird-install/cache-authority.json" or fail('Cannot read cache authority.');
    read $authority, my $hint, 1024;
    close $authority;
    $hint !~ /shorebird-apple-(?:immutable|signed-ios|signed-macos)-v1/ or fail('Apple cache authority requires the protected Apple SDK lock.');
}
my %mutable = map { $_ => 1 } (
    'bin/cache', 'flutter/bin/cache/artifacts',
    'flutter/bin/cache/downloads', 'flutter/bin/cache/shorebird',
);
%mutable = ($state => 1) if $apple;
%mutable = () if $signed_apple;
my $marker = "$root/.shorebird-install";
-d $marker && !-l $marker && -f "$root/$manifest" && !-l "$root/$manifest"
    or fail('Missing protected member manifest.');
open my $index, '<:raw', "$root/$manifest" or fail("Cannot open protected member manifest: $!");
my (%expected, %visited, %directories);
my $previous = '';
my $manifest_hash = $signed_apple ? Digest::SHA->new(256) : undef;
while (my $line = <$index>) {
    $manifest_hash->add($line) if $signed_apple;
    $line =~ /\A([FLX])\t(0|[1-9][0-9]*)\t([a-f0-9]{64})\t([ -~]+)\n\z/
        or fail('Invalid protected member record.');
    my ($kind, $size, $digest, $name) = ($1, $2, $3, $4);
    $name gt $previous && $name !~ m{\\|\A/|//|(?:\A|/)\.\.?(/|\z)}
        or fail("Invalid protected member path $name.");
    if ($signed_apple) {
        $name !~ m{(?:[. ](?:/|\z)|[:*?"<>|])} or fail("Noncanonical signed $target_name member $name.");
    }
    $previous = $name;
    $expected{$name} = [$kind, $size, $digest];
    my $parent = $name;
    while ($parent =~ s{/[^/]+\z}{}) { $directories{$parent} = 1; }
}
close $index or fail('Cannot read protected member manifest.');
if ($signed_apple) {
    $manifest_hash->hexdigest eq $members_pin or fail("Incorrect signed $target_name inventory digest.");
}

my ($apple_owner, $apple_device, $build_uid, @acl_paths);
if ($apple && !$signed_apple) {
    my $authority = '.shorebird-install/cache-authority.json';
    my $row = $expected{$authority};
    my @root_info = lstat $root;
    @root_info && -d _ && !-l _ && ($root_info[2] & 07777) == 0755 or fail('Invalid protected Apple install directory.');
    $apple_owner = $root_info[4];
    $apple_device = $root_info[0];
    $apple_owner == 0 or fail('The protected Apple installation must be owned by root.');
    my $id = $scope_pins[1];
    $id =~ /\Asha256:([a-f0-9]{64})\z/ && $root =~ m{/\Q$1\E/darwin-arm64\z}
        or fail('Invalid protected Apple installation identity.');
    require_apple_endpoint("$root/$authority");
    for my $name ($manifest, $authority) {
        my @info = lstat "$root/$name";
        @info && -f _ && $info[0] == $apple_device && $info[4] == $apple_owner && ($info[2] & 07777) == 0644
            or fail("Invalid protected Apple metadata $name.");
    }
    $row && $row->[0] eq 'F' && $row->[1] <= 1024 or fail('Missing protected Apple cache authority.');
    open my $file, '<:raw', "$root/$authority" or fail('Cannot read protected Apple cache authority.');
    my $data = do { local $/; <$file> };
    close $file;
    length($data) == $row->[1] && Digest::SHA::sha256_hex($data) eq $row->[2]
        or fail('Apple cache authority differs from the protected inventory.');
    $data =~ /\A\{"build_uid":([1-9][0-9]*),"layout":"shorebird-apple-immutable-v1","schema_version":1\}\z/
        or fail('Invalid Apple cache authority.');
    $build_uid = $1;
    $build_uid != $apple_owner && $build_uid == $> && $build_uid == $<
        or fail('Use the enrolled non-root Apple build account.');
    require_apple_endpoint("$root/$state");
    my @state_info = lstat "$root/$state";
    @state_info && -d _ && $state_info[0] == $apple_device && $state_info[4] == $build_uid &&
        ($state_info[2] & 07777) == 0700
        or fail('Invalid writable Apple build state.');
    push @acl_paths, $root, "$root/$manifest", "$root/$state";
}

for my $path (keys %mutable) {
    -d "$root/$path" && !-l "$root/$path" or fail("Invalid writable destination $path.");
    $directories{$path} = 1;
}
my %links;
if ($signed_apple) {
    my %spellings;
    for my $path (keys %directories, keys %expected) {
        my $previous = $spellings{lc $path} //= $path;
        $previous eq $path or fail("Aliased signed $target_name member $path.");
    }
}
find({
    no_chdir => 1,
    wanted => sub {
        my $path = $File::Find::name;
        return if $path eq $root;
        my $name = substr($path, length($root) + 1);
        if ($mutable{$name}) {
            $File::Find::prune = 1;
            return;
        }
        return if $name eq $manifest;
        my @info = lstat $path;
        @info or fail("Cannot inspect $name.");
        if ($signed_apple) {
            (-d _ || $expected{$name}) or fail("Unexpected installed member $name.");
            my $mode = (-d _ || ($expected{$name} && $expected{$name}->[0] eq 'X')) ? 0555 : 0444;
            $info[0] == $signed_device && $info[4] == $> && (-d _ || $info[3] == 1) &&
                (-l _ || ($info[2] & 07777) == $mode) or fail("Invalid signed $target_name member $name.");
        } elsif ($apple) {
            my $mode = -d _ ? 0755 : $expected{$name} && $expected{$name}->[0] eq 'X' ? 0755 : 0644;
            $info[0] == $apple_device && $info[4] == $apple_owner && (-l _ || ($info[2] & 07777) == $mode)
                or fail("Invalid owner or mode of protected Apple member $name.");
            unless (-l _) {
                require_boot_mount('D', $path, @boot_mounts);
                push @acl_paths, $path;
            }
        }
        if (-d _ && !-l _) {
            $directories{$name} or fail("Unexpected installed directory $name.");
            return;
        }
        my $row = $expected{$name} or fail("Unexpected installed member $name.");
        my ($kind, $size, $digest) = @$row;
        if ($kind eq 'L') {
            -l _ or fail("Expected an installed link at $name.");
            my $target = readlink $path;
            defined $target && length($target) == $size && Digest::SHA::sha256_hex($target) eq $digest
                or fail("Incorrect installed link at $name.");
            $links{$name} = $target if $signed_apple;
        } else {
            -f _ && !-l _ && $info[7] == $size && -r $path
                or fail("Incorrect installed size or kind at $name.");
            (($kind eq 'X') == !!($info[2] & 0111)) && ($kind ne 'X' || -x $path)
                or fail("Incorrect installed execute permission at $name.");
            open my $bytes, '<:raw', $path or fail("Cannot read $name: $!");
            Digest::SHA->new(256)->addfile($bytes)->hexdigest eq $digest
                or fail("Incorrect installed digest at $name.");
            close $bytes;
        }
        $visited{$name} = 1;
    },
}, $root);
for my $name (keys %expected) {
    $visited{$name} or fail("Missing installed member $name.");
}
if ($signed_apple) {
    # Resolve relative SDK links against inventory names, never through the
    # external state link or an unverified filesystem target.
    for my $name (keys %links) {
        next if $name eq $state;
        my @parts = split m{/}, $name;
        my @pending = (pop @parts);
        my $depth = 0;
        while (@pending) {
            my $part = shift @pending;
            !@parts || $directories{join '/', @parts} or fail("Invalid link traversal at $name.");
            next if $part eq '.';
            if ($part eq '..') {
                @parts or fail("Escaping signed $target_name link at $name.");
                pop @parts;
                next;
            }
            my $path = join '/', @parts, $part;
            if (exists $links{$path}) {
                $path ne $state && ++$depth <= 40 && $links{$path} !~ m{\A/|//|/\z|\\}
                    or fail("Escaping or cyclic signed $target_name link at $name.");
                unshift @pending, split m{/}, $links{$path};
            } else {
                ($directories{$path} || $expected{$path}) or fail("Dangling signed $target_name link at $name.");
                push @parts, $part;
            }
        }
    }
    my $target = $links{$state} // fail("Missing signed $target_name state link.");
    signed_directory($target);
    my @info = lstat $target;
    @info && -d _ && $info[4] == $> && ($info[2] & 07777) == 0700 && $info[0] != $signed_device &&
        index("$target/", "$signed_mount/") != 0 && index("$signed_mount/", "$target/") != 0
        or fail("Invalid private signed $target_name state directory.");
    signed_apfs_mount($target, 0);
    push @acl_paths, $target;
}
for my $group ([\@acl_paths, qr/\A\s+\d+: /], [\@ancestor_acl_paths,
    qr/\A\s+\d+: .*\ballow\b.*\b(?:write\w*|append|delete\w*|add_file|add_subdirectory|chown)\b/]) {
    my ($paths, $rejected) = @$group;
    while (@$paths) {
        my @batch = splice @$paths, 0, 160;
        open my $acl, '-|', '/bin/ls', '-lde', @batch or fail('Cannot check protected Apple ACLs.');
        while (my $line = <$acl>) {
            $line !~ $rejected or fail('Invalid extended ACL on protected Apple paths.');
        }
        close $acl or fail('Cannot check protected Apple ACLs.');
    }
}
if ($apple) {
    my $ios = $apple_targets{$scope_pins[-1]} eq 'ios-arm64';
    my $engine = 'flutter/bin/cache/artifacts/engine';
    my $release = $ios ? "$engine/ios-release" : "$engine/darwin-x64-release";
    for my $dir ('flutter/bin/cache/dart-sdk', "$engine/common", "$engine/darwin-x64", $release,
        'flutter/bin/cache/artifacts/material_fonts', 'flutter/bin/cache/pkg/sky_engine',
        'flutter/bin/cache/pkg/flutter_gpu', 'bin/internal/tools/patch') {
        $directories{$dir} or fail("Missing protected Apple projection $dir.");
    }
    my $sdk = 'flutter/bin/cache/dart-sdk/bin';
    my @executables = ('bin/internal/tools/patch/patch', "$sdk/dart", "$sdk/dartaotruntime",
        "$release/gen_snapshot_arm64", "$release/analyze_snapshot_arm64", "$engine/darwin-x64/font-subset");
    my @regular = ("$sdk/snapshots/dart2bytecode.dart.snapshot", "$sdk/snapshots/frontend_server_aot.dart.snapshot",
        "$engine/common/flutter_patched_sdk_product/platform_strong.dill");
    if ($ios) {
        push @executables, "$release/ios_linker", "$release/Flutter.xcframework/ios-arm64/Flutter.framework/Flutter";
        push @regular, "$release/Flutter.xcframework/Info.plist";
    } else {
        push @regular, "$release/FlutterMacOS.xcframework/Info.plist",
            "$release/FlutterMacOS.xcframework/macos-arm64/FlutterMacOS.framework/Versions/A/FlutterMacOS";
    }
    for my $name (@executables, @regular) {
        my $row = $expected{$name};
        $row && $row->[0] ne 'L' && $row->[1] > 0 or fail("Missing protected Apple member $name.");
    }
    for my $name (@executables) {
        $expected{$name}->[0] eq 'X' or fail("Missing protected Apple executable permission for $name.");
    }
}

if (@scope_pins) {
    my ($scope_sha, $id, $catalog_sha, $engine, $upstream, $dart, $release_root, $floor,
        $sdk_sha, $sdk_size, $index_sha, $index_size, $scope_kind) = @scope_pins;
    $scope_kind //= 'darwin-arm64-android-arm64-native-runtime';
    ($apple && exists $apple_targets{$scope_kind}) || (!$apple && $scope_kind eq 'darwin-arm64-android-arm64-native-runtime')
        or fail('Unsupported local P4 scope.');
    my $metadata = '.shorebird-install';
    my $owner = (lstat "$root/$manifest")[4];
    for my $path ($root, "$root/$metadata", "$root/$manifest") {
        my @info = lstat $path;
        @info && !-l _ && $info[4] == $owner && !($info[2] & 0022)
            or fail('Invalid protected local P4 metadata owner or mode.');
    }
    my $json = JSON::PP->new->utf8(1)->canonical(1);
    my $scope_name = "$metadata/local-scope.json";
    my $pinned_local_file = sub {
        my ($name, $sha, $size, $limit) = @_;
        my $row = $expected{$name};
        my @info = lstat "$root/$name";
        $row && $row->[0] eq 'F' && $row->[2] eq $sha && $row->[1] <= $limit
            && (!defined($size) || $row->[1] == $size) && @info && $info[4] == $owner && !($info[2] & 0022)
            or fail("Invalid protected local P4 pin for $name.");
        open my $bytes, '<:raw', "$root/$name" or fail("Cannot read $name: $!");
        local $/;
        return scalar <$bytes>;
    };
    my $encoded = $pinned_local_file->($scope_name, $scope_sha, undef, 16384);
    my $scope = $json->decode($encoded);
    ref($scope) eq 'HASH' && $json->encode($scope) eq $encoded
        or fail('Invalid canonical local P4 scope.');
    my %fixed = (schema => 'open-shorebird.p4-local-producer-scope', contract_version => ($apple ? 2 : 1),
        scope => $scope_kind, provenance => 'locally-controlled-build',
        host => 'darwin-arm64', target => ($apple_targets{$scope_kind} // 'android-arm64'), execution => 'native', security_profile => 'hardened',
        toolchain_id => $id, catalog_sha256 => $catalog_sha);
    my @digests = qw(selection_sha256 signer_policy_sha256 release_trust_sha256 producer_record_sha256);
    keys(%$scope) == keys(%fixed) + @digests + 1 && exists($scope->{diversification_profile_id})
        && !defined($scope->{diversification_profile_id})
        or fail('Local P4 scope has unexpected fields.');
    for my $key (keys %fixed) {
        defined($scope->{$key}) && $json->encode([$scope->{$key}]) eq $json->encode([$fixed{$key}])
            or fail("Unexpected local P4 scope value for $key.");
    }
    for my $key (@digests) {
        defined($scope->{$key}) && $scope->{$key} =~ /\A[a-f0-9]{64}\z/
            or fail("Invalid local P4 digest for $key.");
    }
    if ($signed_apple) {
        my $metadata_file = sub {
            my ($name, $limit) = @_;
            my $row = $expected{$name} or fail("Missing signed $target_name metadata $name.");
            return $pinned_local_file->($name, $row->[2], undef, $limit);
        };
        my $record_bytes = $metadata_file->($signed_record, 262144);
        my $record = $json->decode($record_bytes);
        ref($record) eq 'HASH' && ref($record->{overlay}) eq 'HASH' &&
            $record->{overlay_sha256} =~ /\A[0-9a-f]{64}\z/ &&
            $record->{signing_identity} =~ /\A[0-9A-F]{40}\z/ or fail("Invalid signed $target_name overlay or signer.");
        my $target = $links{$state};
        utf8::decode($target) or fail("Invalid signed $target_name state encoding.");
        my %authority = (layout => $signed_layout, build_uid => 0 + $>, schema_version => 1);
        my %deployment = (%authority, toolchain_id => $id, scope => $scope_kind, scope_sha256 => $scope_sha,
            catalog_sha256 => $catalog_sha, selection_sha256 => $scope->{selection_sha256},
            sdk_members_sha256 => $index_sha, state => $target,
            map { $_ => $record->{$_} } qw(overlay overlay_sha256 signing_identity));
        $json->encode(\%deployment) eq $record_bytes &&
            $metadata_file->("$metadata/cache-authority.json", 1024) eq $json->encode(\%authority) &&
            $metadata_file->('flutter/bin/cache/shorebird/layout', 128) eq "$signed_layout\n"
            or fail("Signed $target_name deployment, build account or state differs from the installed pins.");
        for my $name (qw(shorebird_dart_sdk.pins toolchain_security.json shorebird_install.tsv
                         shorebird_bootstrap.sh shorebird_sdk_members.pl artifact-catalog.v4.json.sig)) {
            my ($cli, $flutter) = @expected{"bin/internal/$name", "flutter/bin/internal/$name"};
            $cli && $flutter && $cli->[0] ne 'L' && $flutter->[0] ne 'L' &&
                $cli->[1] && $cli->[2] eq $flutter->[2]
                or fail("Inconsistent signed $target_name bootstrap input $name.");
        }
        $metadata_file->('bin/internal/shorebird_install.tsv', 128) eq "$id\tdarwin-arm64\n"
            or fail("Invalid signed $target_name installation marker.");
        for my $name ('.dart_tool/package_config.json', 'flutter/packages/flutter_tools/.dart_tool/package_config.json') {
            my $row = $expected{$name};
            $row && $row->[0] eq 'F' && $row->[1] or fail("Missing signed $target_name package configuration $name.");
        }
        # The SDK archive index records executable files as regular members.
        my $sdk_index = Digest::SHA->new(256);
        for my $name (sort keys %expected) {
            next unless $name =~ m{\Aflutter/bin/cache/(dart-sdk/.+|LICENSE\.dart_sdk_archive\.md)\z};
            my ($kind, $size, $digest) = @{$expected{$name}};
            $kind = 'F' if $kind eq 'X';
            $sdk_index->add("$kind\t$size\t$digest\t$1\n");
        }
        $sdk_index->hexdigest eq $index_sha or fail('Installed SDK differs from the signed SDK member index.');
    }
    my $selected = $json->decode($pinned_local_file->("$metadata/selection.json", $scope->{selection_sha256}, undef, 65536));
    my %selection_pins = (toolchain_id => $id, security_profile => 'hardened', catalog_sha256 => $catalog_sha,
        engine_revision => $engine, upstream_engine_revision => $upstream, dart_sdk_revision => $dart,
        release_root => $release_root, min_delegations_version => 0 + $floor);
    ref($selected) eq 'HASH' && exists($selected->{diversification_profile_id})
        && !defined($selected->{diversification_profile_id}) or fail('Invalid local P4 selection.');
    for my $key (keys %selection_pins) {
        $json->encode([$selected->{$key}]) eq $json->encode([$selection_pins{$key}])
            or fail("Installed local P4 selection differs for $key.");
    }
    for my $bin ('bin/internal', 'flutter/bin/internal') {
        $pinned_local_file->("$bin/shorebird_artifact_trust.json", $scope->{signer_policy_sha256}, undef, 65536);
        $pinned_local_file->("$bin/shorebird_release_trust.json", $scope->{release_trust_sha256}, undef, 32768);
        $pinned_local_file->("$bin/artifact-catalog.v4.json", $catalog_sha, undef, 8388608);
    }
    $pinned_local_file->("$metadata/p4-local-producer-record.json", $scope->{producer_record_sha256}, undef, 262144);
    $pinned_local_file->("flutter/bin/internal/members/$index_sha.tsv", $index_sha, $index_size, 8388608);
    my $catalog = $json->decode($pinned_local_file->('flutter/bin/internal/artifact-catalog.v4.json', $catalog_sha, undef, 8388608));
    my @sdk = grep { $_->{path} eq 'flutter_infra_release/flutter/$engine/dart-sdk-darwin-arm64.zip' } @{$catalog->{artifacts}};
    @sdk == 1 && $sdk[0]->{sha256} eq $sdk_sha && $sdk[0]->{size} == $sdk_size
        && $sdk[0]->{members}->{sha256} eq $index_sha && $sdk[0]->{members}->{size} == $index_size
        or fail('Local P4 SDK archive or member pin differs from the installed catalog.');
}
