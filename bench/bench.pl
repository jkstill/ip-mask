#!/usr/bin/env perl

# Reproducible throughput benchmark for Net::IP::Pseudonymizer::mask_stream.
#
#   perl bench/bench.pl [--occurrences N] [--per-line N] [--mode MODE]
#                       [--repeated N] [--high N] [--batch-records N]
#
# Generates deterministic log-like input (no randomness), then runs two
# workloads in separate child processes on fresh maps:
#   repeated  N occurrences over a small set of distinct addresses
#   high      N occurrences over a large set of distinct addresses
# and reports distinct count, throughput, peak RSS (VmHWM, Linux), final
# snapshot bytes and commit count. Numbers are measured on the running
# machine; nothing is estimated.

use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../lib";
use File::Temp qw(tempdir);
use Getopt::Long;
use POSIX ();
use Time::HiRes qw(time);
use Net::IP::Pseudonymizer;

my %o = (occurrences => 1_000_000, 'per-line' => 10, mode => 'token',
         repeated => 1_000, high => 100_000, 'batch-records' => 1000);
GetOptions(\%o, 'occurrences=i', 'per-line=i', 'mode=s', 'repeated=i', 'high=i', 'batch-records=i')
    or die "invalid options\n";
die "--high must be below 16777216\n" if $o{high} >= 1 << 24;

my $tmp = tempdir(CLEANUP => 1);
chmod 0700, $tmp;

printf "perl %vd, %s, mode %s, %d occurrences, %d per line, batch %d records\n\n",
    $^V, $^O, $o{mode}, $o{occurrences}, $o{'per-line'}, $o{'batch-records'};
printf "%-9s %9s %10s %12s %9s %10s %12s %8s\n",
    'workload', 'distinct', 'seconds', 'occur/s', 'MiB/s', 'peak RSS', 'snapshot', 'commits';

for my $w ([ repeated => $o{repeated} ], [ high => $o{high} ]) {
    my ($name, $distinct) = @$w;
    my $input = "$tmp/$name.log";
    my $bytes = generate($input, $distinct);
    my $r = run_child($input, $distinct);
    printf "%-9s %9d %10.2f %12.0f %9.2f %8.1f MiB %10.1f KiB %8d\n",
        $name, $r->{distinct}, $r->{seconds}, $o{occurrences} / $r->{seconds},
        $bytes / $r->{seconds} / 2**20, $r->{hwm_kb} / 1024, $r->{snapshot} / 1024, $r->{commits};
}

# Occurrence i uses address index (i * 7919) mod distinct; 7919 is prime, so
# every index appears when occurrences >= distinct and distinct is not a
# multiple of 7919.
sub generate {
    my ($path, $distinct) = @_;
    open my $fh, '>:raw', $path or die "$path: $!\n";
    my ($i, $line, $bytes) = (0, 0, 0);
    while ($i < $o{occurrences}) {
        my @a;
        for (1 .. $o{'per-line'}) {
            last if $i >= $o{occurrences};
            my $idx = ($i++ * 7919) % $distinct + 1;
            push @a, sprintf '10.%d.%d.%d', ($idx >> 16) & 255, ($idx >> 8) & 255, $idx & 255;
        }
        my $text = sprintf "2026-01-01T00:00:%02d host db%d conn %s port 1521 status ok\n",
            $line++ % 60, $line % 7, join(' via ', @a);
        print $fh $text;
        $bytes += length $text;
    }
    close $fh or die "$path: $!\n";
    return $bytes;
}

sub run_child {
    my ($input, $distinct) = @_;
    pipe my $r, my $w or die;
    my $pid = fork // die "fork: $!";
    if (!$pid) {
        close $r;
        my $dir = tempdir(DIR => $tmp);
        chmod 0700, $dir;
        my $m = Net::IP::Pseudonymizer->new(map_dir => $dir, key => 'bench', mode => $o{mode},
                                            batch_records => $o{'batch-records'});
        open my $in,  '<:raw', $input     or die;
        open my $out, '>:raw', '/dev/null' or die;
        my $t0 = time;
        my $s  = $m->mask_stream($in, $out);
        my $dt = time - $t0;
        my ($map) = glob "$dir/*.json";
        my $hwm = 0;
        if (open my $st, '<', '/proc/self/status') { while (<$st>) { $hwm = $1 if /^VmHWM:\s+(\d+)/ } }
        print $w join(' ', $dt, $s->{new_addresses}, -s $map, $hwm, $s->{commits}), "\n";
        close $w;
        POSIX::_exit(0);
    }
    close $w;
    my $line = <$r>;
    waitpid $pid, 0;
    die "benchmark child failed\n" if $? || !defined $line;
    my @v = split ' ', $line;
    return { seconds => $v[0], distinct => $v[1], snapshot => $v[2], hwm_kb => $v[3], commits => $v[4] };
}
