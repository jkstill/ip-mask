use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/lib";
use TestUtil;
use POSIX ();
use Scalar::Util qw(blessed);
use Net::IP::Pseudonymizer;
use Net::IP::Pseudonymizer::Store;

my $IP = '10.77.88.99';

sub open_map { Net::IP::Pseudonymizer->new(key => 'k', @_) }

# Returns the error object thrown by $code (or undef).
sub error_of { eval { $_[0]->(); 1 } ? undef : $@ }

sub check_ok { my $d = shift; eval { Net::IP::Pseudonymizer->check_map(map_dir => $d, key => 'k'); 1 } }

# Failures before the rename leave the prior snapshot intact and no temp file.
for my $point (qw(write sync rename)) {
    my $dir = newdir();
    my $m = open_map(map_dir => $dir);
    $m->mask_ip('10.0.0.1');
    my $before = slurp(map_file($dir));
    my $e;
    {
        local $Net::IP::Pseudonymizer::Store::FAULT = sub { die "injected\n" if $_[0] eq $point };
        $e = error_of(sub { $m->mask_string("new $IP") });
    }
    is(blessed($e) && $e->code, 'MAP_IO_ERROR', "$point failure: MAP_IO_ERROR");
    unlike("$e", qr/\Q$IP\E|new /, "$point failure: safe diagnostic");
    is(slurp(map_file($dir)), $before, "$point failure: prior map intact");
    is(scalar(() = glob "$dir/*.tmp"), 0, "$point failure: temp file removed");
    is($m->lookup($IP), undef, "$point failure: nothing published");
    is($m->mask_string("new $IP"), 'new IP4-000002', "$point failure: retry succeeds");
    ok(check_ok($dir), "$point failure: map valid after retry");
}

# Failure after the rename: commit uncertain, then reload and reuse.
{
    my $dir = newdir();
    my $m = open_map(map_dir => $dir);
    my $e;
    {
        local $Net::IP::Pseudonymizer::Store::FAULT = sub { die "injected\n" if $_[0] eq 'dirsync' };
        $e = error_of(sub { $m->mask_string("x $IP") });
    }
    is(blessed($e) && $e->code, 'COMMIT_UNCERTAIN', 'post-rename failure: COMMIT_UNCERTAIN');
    like(slurp(map_file($dir)), qr/"\Q$IP\E"/, 'the snapshot did land');
    my $rev = slurp(map_file($dir)) =~ /"revision": (\d+)/ && $1;
    is($m->mask_string("x $IP"), 'x IP4-000001', 'retry reloads and reuses the committed mapping');
    is(slurp(map_file($dir)) =~ /"revision": (\d+)/ && $1, $rev, 'retry wrote nothing');
}

# Writers killed before and after the rename.
for my $point (qw(rename dirsync)) {
    my $dir = newdir();
    open_map(map_dir => $dir)->mask_ip('10.0.0.1');
    my $before = slurp(map_file($dir));
    my $pid = fork // die;
    if (!$pid) {
        my $m = open_map(map_dir => $dir);
        $Net::IP::Pseudonymizer::Store::FAULT = sub { POSIX::_exit(9) if $_[0] eq $point };
        $m->mask_string("kill $IP");
        POSIX::_exit(0);
    }
    waitpid $pid, 0;
    is($? >> 8, 9, "writer killed at $point");
    my @tmp = glob "$dir/*.tmp";
    if ($point eq 'rename') {
        is(slurp(map_file($dir)), $before, 'killed before rename: prior map intact');
        is(scalar @tmp, 1, 'killed before rename: its temp file remains');
    }
    else {
        like(slurp(map_file($dir)), qr/"\Q$IP\E"/, 'killed after rename: mapping committed');
        is(scalar @tmp, 0, 'killed after rename: no temp file');
    }
    my $m = open_map(map_dir => $dir);
    is($m->mask_string("kill $IP"), 'kill IP4-000002', "after kill at $point: rerun works with the same alias");
    is(scalar(() = glob "$dir/*.tmp"), scalar @tmp, 'foreign temp files are left alone');
    ok(check_ok($dir), "after kill at $point: map valid");
}

# Permission error on the directory, then recovery.
SKIP: {
    skip 'permission checks do not apply to root', 4 if $> == 0;
    my $dir = newdir();
    my $m = open_map(map_dir => $dir);
    chmod 0500, $dir;
    my $e = error_of(sub { $m->mask_string("p $IP") });
    chmod 0700, $dir;
    is(blessed($e) && $e->code, 'MAP_IO_ERROR', 'unwritable directory: MAP_IO_ERROR');
    unlike("$e", qr/\Q$IP\E/, 'safe diagnostic');
    is($m->mask_string("p $IP"), 'p IP4-000001', 'retry after permissions restored');
    ok(check_ok($dir), 'map valid');
}

# At most one snapshot write per changed batch; none for unchanged batches.
{
    my $dir = newdir();
    my $m = open_map(map_dir => $dir, batch_records => 3);
    my $writes = 0;
    local $Net::IP::Pseudonymizer::Store::FAULT = sub { $writes++ if $_[0] eq 'write' };
    my $in = join '', map { "10.5.0.$_ 10.5.0.$_\n" } 1 .. 9;    # 3 batches, all new
    open my $ih, '<', \$in or die;
    open my $oh, '>', \my $out or die;
    my $r = $m->mask_stream($ih, $oh);
    is($r->{commits}, 3, 'three changed batches');
    is($writes, 3, 'one snapshot write per changed batch');
    open $ih, '<', \$in or die;
    $r = $m->mask_stream($ih, $oh);
    is($writes, 3, 'no writes for a repeat pass');
}

# Stream read and write errors.
{
    package FailingReader;
    sub TIEHANDLE { bless {}, shift }
    sub READ { $! = 5; return undef }    # EIO
    package main;

    my $m = open_map(map_dir => newdir());
    tie *BAD, 'FailingReader';
    open my $oh, '>', \my $out or die;
    is(err_code(sub { $m->mask_stream(\*BAD, $oh) }), 'IO_ERROR', 'read error');

    SKIP: {
        skip 'no /dev/full', 2 unless -c '/dev/full';
        open my $full, '>', '/dev/full' or die;
        open my $ih, '<', \"a 10.6.0.1\n" or die;
        my $e = error_of(sub { $m->mask_stream($ih, $full) });
        is(blessed($e) && $e->code, 'IO_ERROR', 'write error (disk full)');
        is($m->lookup('10.6.0.1'), 'IP4-000001', 'mapping committed before the failed write is reused');
        close $full;    # discard the unwritable buffer quietly
    }
}

done_testing;
