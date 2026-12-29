use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/lib";
use TestUtil;
use File::Temp qw(tempdir);

my $ROOT = "$FindBin::Bin/..";
my $BIN  = "$ROOT/bin/ipmask";
my $TMP  = tempdir(CLEANUP => 1);

# Run ipmask with optional stdin; returns (exit, stdout, stderr).
sub run {
    my ($stdin, @args) = @_;
    spew("$TMP/in", defined $stdin ? $stdin : '');
    my $pid = fork // die "fork: $!";
    if (!$pid) {
        open STDIN,  '<', "$TMP/in"  or die;
        open STDOUT, '>', "$TMP/out" or die;
        open STDERR, '>', "$TMP/err" or die;
        exec $^X, "-I$ROOT/lib", $BIN, @args or die;
    }
    waitpid $pid, 0;
    return ($? >> 8, slurp("$TMP/out"), slurp("$TMP/err"));
}

my $dir = newdir();
my @base = ('--map-dir', $dir, '--key', 'ACME');

my ($rc, $out, $err) = run(undef, '--help');
is($rc, 0, '--help');
like($out, qr/--map-dir/, 'help text');
($rc, $out) = run(undef, '--version');
like($out, qr/^ipmask \d/, '--version');
is((run(undef, '--bogus'))[0], 2, 'unknown option');
is((run(undef, '--key', 'x'))[0], 2, 'missing --map-dir');
is((run(undef, '--map-dir', $dir, '--key', "\xff"))[0], 2, 'invalid UTF-8 key');
is((run(undef, @base, '--mode', 'nope'))[0], 2, 'bad mode');

($rc, $out, $err) = run("a 10.1.2.3\r\nb [fd00::a]:443", @base, '--stats');
is($rc, 0, 'token run');
is($out, "a IP4-000001\r\nb [IP6-000001]:443", 'stdout carries only transformed bytes');
like($err, qr/^ipmask: replacements=2$/m, 'stats on stderr');

spew("$TMP/f1", "one 10.1.2.4\n");
spew("$TMP/f2", "two 10.1.2.3");
($rc, $out) = run("mid 10.1.2.5\n", @base, "$TMP/f1", '-', "$TMP/f2");
is($rc, 0, 'files and stdin');
is($out, "one IP4-000002\nmid IP4-000003\ntwo IP4-000001", 'inputs processed in order');

($rc, $out) = run("8.8.8.8 10.0.0.1 10.1.2.3\n", @base, '--preserve-add', '10.0.0.1');
is($rc, 3, 'policy change refused for an existing key');

($rc, $out, $err) = run(undef, @base, '--check-map');
is($rc, 0, '--check-map');
like($err, qr/ipv4=3/, 'check-map counts');
my $file = map_file($dir);
my $txt = slurp($file);
(my $dup = $txt) =~ s/("addresses": \{\n)/$1    "10.1.2.3": {\n      "group": 1,\n      "host": 9,\n      "id": 9\n    },\n/ or die;
spew($file, $dup);
($rc, undef, $err) = run(undef, @base, '--check-map');
is($rc, 3, 'check-map rejects duplicate keys');
like($err, qr/MAP_CORRUPT/, 'diagnostic code');
unlike($err, qr/10\.1\.2\.3/, 'diagnostic has no addresses');
spew($file, $txt);

($rc, $out, $err) = run("x\n", @base, "$TMP/missing");
is($rc, 4, 'missing input file');
($rc, $out, $err) = run("doc 192.0.2.9\n", @base, '--mode', 'synthetic');
is($rc, 5, 'reserved input');
is($out, '', 'nothing written for the rejected batch');
($rc) = run("bad 10.1.2.300\n", @base, '--strict');
is($rc, 5, 'strict');
($rc) = run(('x' x 100) . "\n", @base, '--max-record-bytes', '50');
is($rc, 5, 'record too large');
($rc) = run(undef, '--map-dir', newdir(), '--key', 'NEW', '--require-existing');
is($rc, 3, 'require-existing');

# --unmask round trip.
{
    my $d = newdir();
    my @k = ('--map-dir', $d, '--key', 'RT', '--mode', 'subnet');
    my $orig = "a 10.7.0.1:1521\r\nb [fd00::7]:443 8.8.8.8\nc 10.7.0.2";
    my ($rc1, $masked) = run($orig, @k);
    is($rc1, 0, 'mask for round trip');
    my ($rc2, $back, $e2) = run($masked . "\nd NET4-009-IP009", @k, '--unmask', '--stats');
    is($rc2, 0, '--unmask');
    is($back, "$orig\nd NET4-009-IP009", 'unmask restores the original bytes');
    like($e2, qr/warning: 1 substitutes were not found/, 'unknown substitutes reported');
    like($e2, qr/^ipmask: restored=3$/m, 'unmask stats');
    unlike($e2, qr/10\.7\.0/, 'stderr carries no addresses');
    is((run($masked, '--map-dir', newdir(), '--key', 'RT', '--unmask'))[0], 3, '--unmask needs an existing map');
    is((run(undef, @k, '--unmask', '--check-map'))[0], 2, '--unmask with --check-map is a usage error');
    my ($rc3, $full) = run($masked, @k, '--unmask', '--ipv6-format', 'full');
    is($rc3, 0, '--ipv6-format full');
    like($full, qr/\[fd00:0:0:0:0:0:0:7\]:443/, 'IPv6 restored in full form');
    is((run($masked, @k, '--ipv6-format', 'full'))[0], 2, '--ipv6-format requires --unmask');
    is((run($masked, @k, '--unmask', '--ipv6-format', 'x'))[0], 2, 'invalid --ipv6-format');
}

# --ignore and --ignore-file.
{
    my $d = newdir();
    my @k = ('--map-dir', $d, '--key', 'IG');
    spew("$TMP/ign", "# versions\n(?i)\\bversion\\s+[0-9.]+\n");
    my ($rc, $out, $err) = run("version 19.12.00.00 and 19.0.0.1 on 10.8.0.1\n", @k,
                               '--ignore-file', "$TMP/ign", '--ignore', 'and \S+', '--strict', '--stats');
    is($rc, 0, 'ignore options with --strict');
    is($out, "version 19.12.00.00 and 19.0.0.1 on IP4-000001\n", 'ignored text untouched, address masked');
    like($err, qr/^ipmask: ignored=1$/m, 'ignored count in stats');
    is((run("x\n", @k, '--ignore', '('))[0], 2, 'invalid pattern is a usage error');
    is((run("x\n", @k, '--ignore-file', "$TMP/none"))[0], 2, 'missing ignore file is a usage error');
    is((run("x\n", @k, '--unmask', '--ignore', 'x'))[0], 2, '--ignore with --unmask is a usage error');
}

# Broken pipe: downstream closes early.
{
    my $big = join '', map { "10.9.0.1 line $_\n" } 1 .. 50_000;
    spew("$TMP/big", $big);
    pipe my $r, my $w or die;
    my $pid = fork // die;
    if (!$pid) {
        close $r;
        open STDOUT, '>&', $w or die;
        open STDERR, '>', "$TMP/err" or die;
        exec $^X, "-I$ROOT/lib", $BIN, @base, '--batch-records', '100', "$TMP/big" or die;
    }
    close $w;
    sysread $r, my $buf, 10;
    close $r;
    waitpid $pid, 0;
    is($? >> 8, 4, 'broken pipe exits 4');
    like(slurp("$TMP/err"), qr/IO_ERROR/, 'broken pipe diagnostic');
}

done_testing;
