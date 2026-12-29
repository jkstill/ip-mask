use strict;
use warnings;
use Test::More;
use Net::IP::Pseudonymizer::Address qw(parse_ip canonical format_ip mask_prefix scan);

# Canonical forms (RFC 5952) and equivalence by packed value.
my @canon = (
    [ '10.1.2.3',                 '10.1.2.3' ],
    [ 'FD00::A',                  'fd00::a' ],
    [ 'fd00:0000:0000:0000:0000:0000:0000:000a', 'fd00::a' ],
    [ '0:0:0:0:0:0:0:1',          '::1' ],
    [ '0:0:0:0:0:0:0:0',          '::' ],
    [ '1:0:0:2:0:0:0:3',          '1:0:0:2::3' ],       # longest run
    [ '1:0:0:2:0:0:3:4',          '1::2:0:0:3:4' ],     # first run on ties
    [ '1:0:2:3:4:5:6:7',          '1:0:2:3:4:5:6:7' ],  # no single-zero compression
    [ '::ffff:1.2.3.4',           '::ffff:102:304' ],   # hexadecimal tail
    [ '2001:DB8::1:0:0:1',        '2001:db8::1:0:0:1' ],
);
for (@canon) {
    my ($in, $want) = @$_;
    my $pk = parse_ip($in);
    ok($pk, "parse $in") and is(canonical($pk), $want, "canonical $in");
}
is(parse_ip('fd00::a'), parse_ip('FD00:0:0::0:A'), 'equivalent spellings share a key');
isnt(parse_ip('::ffff:1.2.3.4'), parse_ip('1.2.3.4'), 'mapped IPv6 has its own identity');

for my $bad (qw(010.1.2.3 1.2.3.256 1.2.3 1.2.3.4.5 ::1.02.3.4 1:2:3:4:5:6:7:8:9 fe80::1%eth0
                [::1] 1.2.3.4/32 00000::1 g::1), ' 1.2.3.4', '') {
    ok(!parse_ip($bad), "reject '$bad'");
}

# Restored-output formats.
my @fmt = (
    [ q{fe80::},          q{fe80:0:0:0:0:0:0:0}, q{fe80:0000:0000:0000:0000:0000:0000:0000} ],
    [ q{::1},             q{0:0:0:0:0:0:0:1},    q{0000:0000:0000:0000:0000:0000:0000:0001} ],
    [ q{::ffff:1.2.3.4},  q{0:0:0:0:0:ffff:102:304}, q{0000:0000:0000:0000:0000:ffff:0102:0304} ],
    [ q{10.1.2.3},        q{10.1.2.3},           q{10.1.2.3} ],
);
for (@fmt) {
    my ($in, $full, $padded) = @$_;
    my $pk = parse_ip($in);
    is(format_ip($pk, q{compressed}), canonical($pk), "compressed $in");
    is(format_ip($pk, q{full}),       $full,          "full $in");
    is(format_ip($pk, q{padded}),     $padded,        "padded $in");
}

# Prefix grouping, including non-byte boundaries.
my $g = sub { canonical(mask_prefix(parse_ip($_[0]), $_[1])) };
is($g->('10.23.33.124', 24), '10.23.33.0',   '/24');
is($g->('10.0.15.255', 20),  '10.0.0.0',     '/20 low');
is($g->('10.0.16.1', 20),    '10.0.16.0',    '/20 high');
is($g->('10.1.2.3', 0),      '0.0.0.0',      '/0');
is($g->('10.1.2.3', 32),     '10.1.2.3',     '/32');
is($g->('fd00::1:2', 64),    'fd00::',       '/64');
is($g->('fd00::1', 128),     'fd00::1',      '/128');
is($g->('fd00:abcd::', 20),  'fd00:a000::',  '/20 v6');

# Scanner: which spans are found, and how many suspicious candidates.
my @scan = (
    [ '(HOST=10.1.2.3)(PORT=1521)',   ['10.1.2.3'], 0 ],
    [ 'http://10.1.2.3:8080/x',       ['10.1.2.3'], 0 ],
    [ 'jdbc 10.1.2.3:01521',          ['10.1.2.3'], 0 ],
    [ 'ssh [fe80::1%eth0]:443',       ['fe80::1'],  0 ],
    [ 'net fd00::1/64 ok',            ['fd00::1'],  0 ],
    [ 'reached 10.1.2.3.',            ['10.1.2.3'], 0 ],
    [ 'reached fd00::1.',             ['fd00::1'],  0 ],
    [ 'addr:10.1.2.3',                ['10.1.2.3'], 0 ],
    [ 'ID:fe80::1',                   ['fe80::1'],  0 ],
    [ 'a 10.1.2.3,10.1.2.4;',         ['10.1.2.3', '10.1.2.4'], 0 ],
    [ 'mapped ::ffff:10.1.2.3 here',  ['::ffff:10.1.2.3'], 0 ],
    [ 'UPPER FD00::A',                ['FD00::A'],  0 ],
    [ 'bare 2001:db8::1:443',         ['2001:db8::1:443'], 0 ],
    [ 'version 19.0.0.1',             ['19.0.0.1'], 0 ],
    [ 'oracle 19.3.0.0.0',            [], 0 ],
    [ 'oid 1.3.6.1.4.1',              [], 0 ],
    [ 'mac 00:1a:2b:3c:4d:5e',        [], 0 ],
    [ 'at 12:34:56.789',              [], 0 ],
    [ '2024-01-02T03:04:05Z',         [], 0 ],
    [ 'x1.2.3.4 and 1.2.3.4x',        [], 0 ],
    [ 'Net::IP and Foo::Bar',         [], 0 ],
    [ 'bad 10.1.2.300',               [], 1 ],
    [ 'bad 010.1.2.3',                [], 1 ],
    [ 'bad fe80::1::2',               [], 1 ],
    [ 'bad 10.1.2.300:1521',          [], 1 ],
);
for (@scan) {
    my ($text, $want, $susp) = @$_;
    my ($hits, $n) = scan($text);
    my @got = map { substr($text, $_->[0], $_->[1]) } @$hits;
    is_deeply(\@got, $want, "scan: $text");
    is(scalar @$n, $susp, "suspicious: $text");
}

done_testing;
