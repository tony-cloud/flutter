# Copyright 2026 The Open Shorebird Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

use strict;
use warnings;
use Digest::SHA;
use File::Find;

sub fail { die "Shorebird installed members: $_[0]\n"; }
my ($root) = @ARGV;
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
