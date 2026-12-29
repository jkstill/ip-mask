use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/lib";
use TestUtil;
use Digest::SHA qw(sha256_hex);
use Fcntl qw(:flock O_RDWR);
use POSIX ();
use Time::HiRes qw(time);
use Net::IP::Pseudonymizer;

my $KIDS   = 6;
my @SHARED = map { "10.0.0.$_" } 1 .. 40;

# Competing writers against one key: shared and disjoint addresses, token and
# synthetic modes, released together through a pipe barrier with no map yet.
{
    my $dir = newdir();
    pipe my $gate_r, my $gate_w or die;
    my @pids;
    for my $c (1 .. $KIDS) {
        my $pid = fork // die "fork: $!";
        if (!$pid) {
            close $gate_w;
            sysread $gate_r, my $x, 1;    # wait for release
            my $ok = eval {
                my $mode = $c % 2 ? 'token' : 'synthetic';
                my $m = Net::IP::Pseudonymizer->new(map_dir => $dir, key => 'race', mode => $mode);
                my @own = map { "10.$c.1.$_" } 1 .. 20;
                open my $out, '>', "$dir/kid.$c" or die;
                print $out "mode $mode\n";
                for my $round (0 .. 9) {
                    my @batch = (@SHARED[ $round * 4 .. $round * 4 + 3 ], @own[ $round * 2, $round * 2 + 1 ]);
                    @batch = reverse @batch if $c % 3 == 0;
                    my $res = $m->mask_batch(\@batch);
                    print $out "$batch[$_] $res->[$_]\n" for 0 .. $#batch;
                }
                print $out "commits ", $m->stats->{commits}, "\n";
                close $out or die;
                1;
            };
            print STDERR "kid $c: $@\n" unless $ok;
            POSIX::_exit($ok ? 0 : 1);
        }
        push @pids, $pid;
    }
    close $gate_r;
    close $gate_w;    # release everyone at once
    my $failed = 0;
    for (@pids) { waitpid $_, 0; $failed++ if $? }
    is($failed, 0, "$KIDS concurrent writers finished");

    my (%label, %owner, $commits);
    for my $c (1 .. $KIDS) {
        open my $in, '<', "$dir/kid.$c" or die;
        chomp(my $mode = <$in>);
        $mode =~ s/^mode //;
        while (<$in>) {
            chomp;
            if (/^commits (\d+)/) { $commits += $1; next }
            my ($ip, $l) = split / /;
            push @{ $label{$mode}{$ip} }, $l;
        }
    }
    for my $mode (sort keys %label) {
        my ($inconsistent, %by_label) = (0);
        for my $ip (keys %{ $label{$mode} }) {
            my %u = map { $_ => 1 } @{ $label{$mode}{$ip} };
            $inconsistent++ if keys %u > 1;
            push @{ $by_label{$_} }, $ip for keys %u;
        }
        is($inconsistent, 0, "$mode: every process saw the same alias per address");
        is(scalar(grep { @$_ > 1 } values %by_label), 0, "$mode: no alias shared by two addresses");
    }

    my $chk = Net::IP::Pseudonymizer->check_map(map_dir => $dir, key => 'race');
    is($chk->{ipv4}, 40 + 20 * $KIDS, 'no lost entries');
    is($chk->{revision}, $commits, 'revision equals total commits: no lost writes');
    my $syn = Net::IP::Pseudonymizer->new(map_dir => $dir, key => 'race', mode => 'synthetic');
    my $tok = Net::IP::Pseudonymizer->new(map_dir => $dir, key => 'race', mode => 'token');
    my $mismatch = 0;
    for my $mode (keys %label) {
        my $m = $mode eq 'token' ? $tok : $syn;
        $mismatch += grep { $m->lookup($_) ne $label{$mode}{$_}[0] } keys %{ $label{$mode} };
    }
    is($mismatch, 0, 'final map agrees with every emitted alias');
}

# Lock timeout, lock-free repeat passes, and unrelated keys in parallel.
{
    my $dir = newdir();
    my $a = Net::IP::Pseudonymizer->new(map_dir => $dir, key => 'A', lock_timeout => 0.3);
    my $b = Net::IP::Pseudonymizer->new(map_dir => $dir, key => 'B', lock_timeout => 0.3);
    $a->mask_ip('10.0.0.1');
    sysopen my $held, "$dir/" . sha256_hex('A') . '.lock', O_RDWR or die;
    flock $held, LOCK_EX or die;

    my $t0 = time;
    is(err_code(sub { $a->mask_ip('10.0.0.2') }), 'LOCK_TIMEOUT', 'lock timeout');
    my $waited = time - $t0;
    ok($waited >= 0.25 && $waited < 5, 'waited about the configured timeout');
    is($a->mask_string('again 10.0.0.1'), 'again IP4-000001', 'resolved input needs no lock');
    is($b->mask_ip('10.0.0.2'), 'IP4-000001', 'unrelated key proceeds while A is locked');

    flock $held, LOCK_UN;
    is($a->mask_ip('10.0.0.2'), 'IP4-000002', 'works after the lock is released');
}

# Instances must not cross fork.
{
    my $m = Net::IP::Pseudonymizer->new(map_dir => newdir(), key => 'f');
    my $pid = fork // die;
    if (!$pid) {
        my $code = err_code(sub { $m->mask_ip('10.0.0.1') });
        POSIX::_exit($code eq 'FORKED' ? 0 : 1);
    }
    waitpid $pid, 0;
    is($?, 0, 'child use of parent instance raises FORKED');
    is($m->mask_ip('10.0.0.1'), 'IP4-000001', 'parent instance unaffected');
}

done_testing;
