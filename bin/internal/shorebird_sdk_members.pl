# Copyright 2026 The Open Shorebird Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

use strict;
use warnings;
use Digest::SHA;
use File::Find;
use JSON::PP;

sub fail { die "Shorebird installed members: $_[0]\n"; }
my ($root, @scope_pins) = @ARGV;
my $manifest = '.shorebird-install/members.tsv';
my %mutable = map { $_ => 1 } (
    'bin/cache', 'flutter/bin/cache/artifacts',
    'flutter/bin/cache/downloads', 'flutter/bin/cache/shorebird',
);
my $marker = "$root/.shorebird-install";
-d $marker && !-l $marker && -f "$root/$manifest" && !-l "$root/$manifest"
    or fail('Missing protected member manifest.');
open my $index, '<:raw', "$root/$manifest" or fail("Cannot open protected member manifest: $!");
my (%expected, %visited, %directories);
my $previous = '';
while (my $line = <$index>) {
    $line =~ /\A([FLX])\t(0|[1-9][0-9]*)\t([a-f0-9]{64})\t([ -~]+)\n\z/
        or fail('Invalid protected member record.');
    my ($kind, $size, $digest, $name) = ($1, $2, $3, $4);
    $name gt $previous && $name !~ m{\\|\A/|//|(?:\A|/)\.\.?(/|\z)}
        or fail("Invalid protected member path $name.");
    $previous = $name;
    $expected{$name} = [$kind, $size, $digest];
    my $parent = $name;
    while ($parent =~ s{/[^/]+\z}{}) { $directories{$parent} = 1; }
}
close $index;

for my $path (keys %mutable) {
    -d "$root/$path" && !-l "$root/$path" or fail("Invalid writable destination $path.");
    $directories{$path} = 1;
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

if (@scope_pins) {
    my ($scope_sha, $id, $catalog_sha, $engine, $upstream, $dart, $release_root, $floor,
        $sdk_sha, $sdk_size, $index_sha, $index_size) = @scope_pins;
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
    my %fixed = (schema => 'open-shorebird.p4-local-producer-scope', contract_version => 1,
        scope => 'darwin-arm64-android-arm64-native-runtime', provenance => 'locally-controlled-build',
        host => 'darwin-arm64', target => 'android-arm64', execution => 'native', security_profile => 'hardened',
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
