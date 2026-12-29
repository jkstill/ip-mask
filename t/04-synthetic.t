use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/lib";
use TestUtil;
use Net::IP::Pseudonymizer;

sub open_map { Net::IP::Pseudonymizer->new(key => 'k', @_) }

my @hosts = map { my $i = $_; sprintf '10.%d.%d.%d', int($i / 65536), int($i / 256) % 256, $i % 256 } 1 .. 763;

# Pool of 762, then exhaustion without output, then reuse.
{
    my $dir = newdir();
    my $m = open_map(map_dir => $dir, mode => 'synthetic');
    my $out = $m->mask_batch([ @hosts[0 .. 761] ]);
    is($out->[0],   '192.0.2.1',     'first');
    is($out->[253], '192.0.2.254',   'end of first block');
    is($out->[254], '198.51.100.1',  'second block');
    is($out->[761], '203.0.113.254', 'last');
    my %seen;
    is(scalar(grep { !$seen{$_}++ } @$out), 762, 'all distinct');
    my $before = slurp(map_file($dir));
    is(err_code(sub { $m->mask_batch([ $hosts[0], $hosts[762] ]) }), 'POOL_EXHAUSTED', '763rd rejected');
    is(slurp(map_file($dir)), $before, 'map unchanged by failed batch');
    is($m->mask_string("again $hosts[5]"), 'again 192.0.2.6', 'existing assignment still served');
    $m->close;
    my $t = open_map(map_dir => $dir, mode => 'token');
    is($t->mask_ip($hosts[762]), 'IP4-000763', 'token mode remains usable');
}

# Reserved inputs.
{
    my $dir = newdir();
    my $s = open_map(map_dir => $dir, mode => 'synthetic');
    is(err_code(sub { $s->mask_batch(['10.0.0.1', 'doc 192.0.2.77']) }), 'RESERVED_INPUT', 'raw pool address, synthetic');
    is($s->lookup('10.0.0.1'), undef, 'nothing allocated');
    is(err_code(sub { $s->mask_string('2001:db8::5') }), 'RESERVED_INPUT', 'raw IPv6 pool address');
    is($s->mask_string('192.0.2.0 192.0.2.255'), '192.0.2.1 192.0.2.2', 'block edges outside the candidate range are ordinary');
    $s->close;
    my $t = open_map(map_dir => $dir, mode => 'token');
    is(err_code(sub { $t->mask_string('198.51.100.7') }), 'RESERVED_INPUT', 'reserved in token mode once synthetic exists');

    my $d2 = newdir();
    my $t2 = open_map(map_dir => $d2, mode => 'token');
    is($t2->mask_string('doc 192.0.2.5'), 'doc IP4-000001', 'token mode accepts doc addresses before synthetic use');
    $t2->close;
    is(err_code(sub { open_map(map_dir => $d2, mode => 'synthetic') }), 'RESERVED_INPUT', 'enabling synthetic checks prior originals');
}

# Preserved addresses inside a pool are excluded from allocation.
{
    my $m = open_map(map_dir => newdir(), mode => 'synthetic', preserve_add => ['192.0.2.1']);
    is($m->mask_string('192.0.2.1 10.0.0.1'), '192.0.2.1 192.0.2.2', 'preserved pool address skipped and kept');
}

# Prefix edge cases and padding beyond 999 hosts.
{
    my $z = open_map(map_dir => newdir(), mode => 'subnet', prefix4 => 0, prefix6 => 0);
    is($z->mask_string('1.2.3.4 200.1.1.1 fd00::1 2001::1'), 'NET4-001-IP001 NET4-001-IP002 NET6-001-IP001 NET6-001-IP002', '/0');
    my $f = open_map(map_dir => newdir(), mode => 'subnet', prefix4 => 32, prefix6 => 128);
    is($f->mask_string('10.0.0.1 10.0.0.2 fd00::1 fd00::2'), 'NET4-001-IP001 NET4-002-IP001 NET6-001-IP001 NET6-002-IP001', '/32 and /128');
    my $n = open_map(map_dir => newdir(), mode => 'subnet', prefix4 => 20);
    is($n->mask_string('10.0.0.1 10.0.15.255 10.0.16.1'), 'NET4-001-IP001 NET4-001-IP002 NET4-002-IP001', 'non-byte prefix');

    my $p = open_map(map_dir => newdir(), mode => 'subnet', prefix4 => 16);
    my @big = map { sprintf '10.0.%d.%d', int($_ / 256), $_ % 256 } 1 .. 1001;
    my $out = $p->mask_batch(\@big);
    is($out->[998],  'NET4-001-IP999',  'host 999');
    is($out->[999],  'NET4-001-IP1000', 'host 1000 widens past the padding');
    is($p->reverse_lookup('NET4-001-IP1000'), $big[999], 'reverse of widened label');
    is($p->stats->{commits}, 1, 'one commit for the whole batch');
}

done_testing;
