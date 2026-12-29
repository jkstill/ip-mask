use strict;
use warnings;
use utf8;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/lib";
use TestUtil;
use Encode ();
use Net::IP::Pseudonymizer;

my $ORIG = "conn (HOST=10.1.2.3)(PORT=1521)\r\nURL http://[fe80::1%eth0]:443/x, net fd00::1/64.\n"
         . "dns 8.8.8.8 and ::1; Café → 10.1.2.4\n\nend 10.1.2.3";

sub open_map { Net::IP::Pseudonymizer->new(key => 'k', @_) }

sub stream {
    my ($m, $in) = @_;
    open my $ih, '<', \$in or die;
    open my $oh, '>', \my $out or die;
    my $c = $m->unmask_stream($ih, $oh);
    close $oh;
    return ($out, $c);
}

# Round trip in every mode, as string, batch and stream.
for my $mode (qw(token subnet synthetic)) {
    my $dir = newdir();
    my $m = open_map(map_dir => $dir, mode => $mode);
    my $masked = $m->mask_string($ORIG);
    isnt($masked, $ORIG, "$mode: text was masked");
    is($m->unmask_string($masked), $ORIG, "$mode: unmask_string restores the original");
    my ($text, $c) = $m->unmask_string($masked);
    is_deeply($c, { records => 1, restored => 5, unknown => 0 }, "$mode: counts (two addresses are preserved)");
    is_deeply(scalar $m->unmask_batch([ $masked, '', 'none' ]), [ $ORIG, '', 'none' ], "$mode: unmask_batch");
    my ($out, $sc) = stream($m, Encode::encode("UTF-8", $masked));
    is($out, Encode::encode("UTF-8", $ORIG), "$mode: unmask_stream restores the original bytes");
    is($sc->{records}, 5, "$mode: stream record count");

    # Read-only: no write, no revision change, no allocation.
    my $file = map_file($dir);
    my ($before, $ino) = (slurp($file), (stat $file)[1]);
    $m->unmask_string("$masked 10.9.9.9");
    is(slurp($file), $before, "$mode: unmask does not change the map");
    is((stat $file)[1], $ino, "$mode: unmask does not rewrite the map");
    is($m->lookup('10.9.9.9'), undef, "$mode: unmask never allocates");
}

# Canonical spelling, unknown and foreign substitutes.
{
    my $m = open_map(map_dir => newdir(), mode => 'token');
    my $masked = $m->mask_string('a FD00:0::A b 10.1.2.3');
    is($m->unmask_string($masked), 'a fd00::a b 10.1.2.3', 'originals return in canonical form');
    my ($t, $c) = $m->unmask_string('IP4-000001 IP4-999999 NET4-001-IP001 192.0.2.1 IP4-1');
    is($t, '10.1.2.3 IP4-999999 NET4-001-IP001 192.0.2.1 IP4-1', 'only known substitutes of this mode are replaced');
    is_deeply($c, { records => 1, restored => 1, unknown => 1 }, 'unknown substitute counted');
    is(err_code(sub { $m->unmask_batch([undef]) }), 'BAD_ARGUMENT', 'undefined element');
    is(err_code(sub { $m->unmask_string(undef) }), 'BAD_ARGUMENT', 'undefined string');
}

# Restored IPv6 format is selectable; the map is unaffected.
{
    my $dir = newdir();
    my $src = '[enp0s8(:.*)?:[fe80:0:0:0:0:0:0:0]] fd00::1/64 10.1.2.3 ::1';
    my $masked = open_map(map_dir => $dir, mode => 'subnet')->mask_string($src);
    my %want = (
        compressed => '[enp0s8(:.*)?:[fe80::]] fd00::1/64 10.1.2.3 ::1',
        full       => '[enp0s8(:.*)?:[fe80:0:0:0:0:0:0:0]] fd00:0:0:0:0:0:0:1/64 10.1.2.3 ::1',
        padded     => '[enp0s8(:.*)?:[fe80:0000:0000:0000:0000:0000:0000:0000]] '
                    . 'fd00:0000:0000:0000:0000:0000:0000:0001/64 10.1.2.3 ::1',
    );
    for my $f (sort keys %want) {
        my $m = open_map(map_dir => $dir, mode => 'subnet', ipv6_format => $f);
        is($m->unmask_string($masked), $want{$f}, "ipv6_format $f (preserved ::1 keeps its spelling)");
    }
    my $oracle = '[enp0s8(:.*)?:[fe80:0:0:0:0:0:0:0]][enp0s3(:.*)?:[fe80:0:0:0:0:0:0:0]] 192.168.1.0';
    my $om = open_map(map_dir => $dir, mode => 'subnet', ipv6_format => 'full');
    is($om->unmask_string($om->mask_string($oracle)), $oracle,
       'full form recreates a source that uses it throughout exactly');
    is(err_code(sub { open_map(map_dir => $dir, ipv6_format => 'long') }), 'BAD_ARGUMENT', 'invalid ipv6_format');
}

# Preserved addresses inside a synthetic pool are not substitutes.
{
    my $m = open_map(map_dir => newdir(), mode => 'synthetic', preserve_add => ['192.0.2.1']);
    my $masked = $m->mask_string('keep 192.0.2.1 hide 10.0.0.1');
    is($masked, 'keep 192.0.2.1 hide 192.0.2.2', 'masked');
    my ($t, $c) = $m->unmask_string($masked);
    is($t, 'keep 192.0.2.1 hide 10.0.0.1', 'preserved pool address left alone');
    is($c->{unknown}, 0, 'and not counted as unknown');
}

# Substitutes assigned by another process are found after a reload.
{
    my $dir = newdir();
    my $a = open_map(map_dir => $dir);
    my $b = open_map(map_dir => $dir);
    my $masked = $a->mask_string('new 10.4.4.4');
    is($b->unmask_string($masked), 'new 10.4.4.4', 'reloads to resolve unknown substitutes');
}

# Wrong key leaves text unchanged.
{
    my $dir = newdir();
    my $masked = open_map(map_dir => $dir)->mask_string('x 10.5.5.5');
    my $other = Net::IP::Pseudonymizer->new(map_dir => $dir, key => 'other');
    my ($t, $c) = $other->unmask_string($masked);
    is($t, $masked, 'other key restores nothing');
    is($c->{unknown}, 1, 'and reports it');
}

done_testing;
