use strict;
use warnings;
use utf8;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/lib";
use TestUtil;
use Digest::SHA qw(sha256_hex);
use Encode ();
use Net::IP::Pseudonymizer;

my $KEY = 'customer-42/project-7';
my @IN  = ('10.23.33.124:1521', '10.23.33.125/27', '10.45.67.124', '[fd00::a]:443', '10.23.33.124');
my %WANT = (
    token     => ['IP4-000001:1521', 'IP4-000002/27', 'IP4-000003', '[IP6-000001]:443', 'IP4-000001'],
    subnet    => ['NET4-001-IP001:1521', 'NET4-001-IP002/27', 'NET4-002-IP001', '[NET6-001-IP001]:443', 'NET4-001-IP001'],
    synthetic => ['192.0.2.1:1521', '192.0.2.2/27', '192.0.2.3', '[2001:db8::1]:443', '192.0.2.1'],
);
my %ORIG = (1 => '10.23.33.124', 2 => '10.23.33.125', 3 => '10.45.67.124');

sub open_map { Net::IP::Pseudonymizer->new(key => $KEY, @_) }

# 1. The example table, per mode, on a fresh map; restart; reverse.
for my $mode (qw(token subnet synthetic)) {
    my $dir = newdir();
    my $m   = open_map(map_dir => $dir, mode => $mode);
    is_deeply($m->mask_batch(\@IN), $WANT{$mode}, "table: $mode");
    $m->close;
    $m = open_map(map_dir => $dir, mode => $mode);
    is_deeply($m->mask_batch([reverse @IN]), [reverse @{ $WANT{$mode} }], "restart: $mode");
    my @alias = map { (my $a = $_) =~ s/^\[|\].*$|[:\/].*$//g; $a } @{ $WANT{$mode} }[0, 1, 2];
    is($m->reverse_lookup($alias[$_ - 1]), $ORIG{$_}, "reverse $mode $_") for 1 .. 3;
    is($m->reverse_lookup($mode eq 'synthetic' ? '2001:db8::1' : $mode eq 'token' ? 'IP6-000001' : 'NET6-001-IP001'),
       'fd00::a', "reverse $mode v6");
    is($m->reverse_lookup('IP4-1'), undef, "inexact alias: $mode");
    is($m->reverse_lookup('IP4-000099'), undef, "unknown alias: $mode");
    is($m->lookup('10.23.33.124'), $WANT{$mode}[4], "lookup: $mode");
    is($m->lookup('10.99.99.99'), undef, "lookup never allocates: $mode");
    is($m->mask_ip('10.23.33.125'), (split m{/}, $WANT{$mode}[1])[0], "mask_ip: $mode");
}

# 2. Alternate modes over one shared map keep earlier assignments.
{
    my $dir = newdir();
    my $t = open_map(map_dir => $dir, mode => 'token');
    is_deeply($t->mask_batch([@IN[0, 1]]), [@{ $WANT{token} }[0, 1]], 'token first');
    $t->close;
    my $s = open_map(map_dir => $dir, mode => 'synthetic');
    is_deeply($s->mask_batch(\@IN), $WANT{synthetic}, 'synthetic second');
    $s->close;
    my $n = open_map(map_dir => $dir, mode => 'subnet');
    is_deeply($n->mask_batch(\@IN), $WANT{subnet}, 'subnet third');
    $n->close;
    $t = open_map(map_dir => $dir, mode => 'token');
    is_deeply($t->mask_batch(\@IN), $WANT{token}, 'token again unchanged');
    is($t->reverse_lookup('192.0.2.1'), undef, 'reverse is bound to the instance mode');
}

# 3. Independent keys, Unicode, slashes and traversal strings.
{
    my $dir = newdir();
    my $a = Net::IP::Pseudonymizer->new(map_dir => $dir, key => 'A');
    my $b = Net::IP::Pseudonymizer->new(map_dir => $dir, key => 'B');
    is($a->mask_ip('10.0.0.1'), 'IP4-000001', 'key A');
    is($b->mask_ip('10.0.0.2'), 'IP4-000001', 'key B reuses labels independently');
    is($a->lookup('10.0.0.2'), undef, 'keys do not share mappings');
    my $ka = Net::IP::Pseudonymizer->new(map_dir => $dir, key => 'a');
    is($ka->lookup('10.0.0.1'), undef, 'keys are case-sensitive');
    for my $k ('Kunde Müller/Projekt 7', '../../etc/passwd', 'a/b/c', "日本 顧客") {
        my $m = Net::IP::Pseudonymizer->new(map_dir => $dir, key => $k);
        ok(-f "$dir/" . sha256_hex(Encode::encode('UTF-8', $k)) . '.json', "hashed file name for key");
        is($m->mask_ip('10.9.9.9'), 'IP4-000001', 'unusual key works');
    }
    my @files = glob "$dir/*";
    ok(!grep({ !m{/[0-9a-f]{64}\.(?:json|lock)\z} } @files), 'only hashed names in map_dir');
    for my $bad ('', ' lead', 'trail ', "tab\there", "nl\n", "a\x{D800}b", undef, [1]) {
        is(err_code(sub { no warnings; Net::IP::Pseudonymizer->new(map_dir => $dir, key => $bad) }),
           'BAD_KEY', 'reject bad key');
    }
    is(err_code(sub { Net::IP::Pseudonymizer->new(map_dir => "$dir/missing", key => 'k') }),
       'BAD_MAP_DIR', 'missing directory');
    is(err_code(sub { Net::IP::Pseudonymizer->new(key => 'k') }), 'BAD_ARGUMENT', 'map_dir required');
    is(err_code(sub { Net::IP::Pseudonymizer->new(map_dir => $dir, key => 'k', mode => 'x') }),
       'BAD_ARGUMENT', 'bad mode');
    is(err_code(sub { Net::IP::Pseudonymizer->new(map_dir => $dir, key => 'k', bogus => 1) }),
       'BAD_ARGUMENT', 'unknown option');
    is(err_code(sub { Net::IP::Pseudonymizer->new(map_dir => $dir, key => 'k', prefix4 => 33) }),
       'BAD_ARGUMENT', 'prefix4 out of range');
}

# 4. Preservation: defaults, expanded and mapped forms, overrides, near misses.
{
    my $dir = newdir();
    my $m = open_map(map_dir => $dir);
    my @def = Net::IP::Pseudonymizer->default_preserve;
    push @{ [ Net::IP::Pseudonymizer->default_preserve ] }, '9.9.9.9';
    is_deeply([ Net::IP::Pseudonymizer->default_preserve ], \@def, 'default_preserve returns a copy');
    my @keep = (@def, '0:0:0:0:0:0:0:1', '::FFFF:127.0.0.1', '::ffff:8.8.8.8', '2001:4860:4860:0:0:0:0:8888');
    is_deeply($m->mask_batch(\@keep), \@keep, 'preserved addresses keep exact spelling');
    is($m->mask_ip('8.8.8.8'), '8.8.8.8', 'mask_ip on preserved');
    is($m->lookup('::1'), '::1', 'lookup on preserved');
    is($m->stats->{new_addresses}, 0, 'no IDs for exceptions');
    is($m->mask_string('8.8.8.9 127.0.0.2'), 'IP4-000001 IP4-000002', 'near misses are masked');
    $m->close;

    my $d2 = newdir();
    my $p = open_map(map_dir => $d2, preserve_add => ['10.0.0.1'], preserve_remove => ['8.8.8.8']);
    is($p->mask_string('10.0.0.1 8.8.8.8 ::ffff:10.0.0.1'), '10.0.0.1 IP4-000001 ::ffff:10.0.0.1', 'overrides');
    $p->close;
    is(err_code(sub { open_map(map_dir => $d2, preserve_add => ['10.0.0.1']) }),
       'MAP_POLICY_MISMATCH', 'policy change needs a new key');
    is(err_code(sub { open_map(map_dir => newdir(), preserve_add => ['1.2.3.4'], preserve_remove => ['1.2.3.4']) }),
       'BAD_ARGUMENT', 'contradictory overrides');
    is(err_code(sub { open_map(map_dir => newdir(), preserve_add => ['1.2.3.4:80']) }),
       'BAD_ARGUMENT', 'invalid override');
}

# 5. Exact preservation of surrounding text; caller data untouched.
{
    my $m = open_map(map_dir => newdir(), mode => 'subnet');
    my $text = "Host (HOST=10.1.2.3)(PORT=1521)\r\nURL http://[fe80::1%eth0]:443/x, net fd00::1/64.\r\nend 10.1.2.4";
    my $copy = $text;
    is($m->mask_string($text),
       "Host (HOST=NET4-001-IP001)(PORT=1521)\r\nURL http://[NET6-001-IP001%eth0]:443/x, net NET6-002-IP001/64.\r\nend NET4-001-IP002",
       'punctuation, CRLF, zones, ports, CIDR and missing final newline kept');
    is($text, $copy, 'input not modified');

    my $u = "Café → 10.1.2.3 ✓";
    my $out = $m->mask_string($u);
    is($out, "Café → NET4-001-IP001 ✓", 'Unicode text kept');
    ok(utf8::is_utf8($out), 'character string stays characters');
    my $bytes = Encode::encode('UTF-8', $u);
    my $bo = $m->mask_string($bytes);
    ok(!utf8::is_utf8($bo), 'byte string stays bytes');
    is($bo, Encode::encode('UTF-8', "Café → NET4-001-IP001 ✓"), 'byte output');

    my @list = ('', '10.1.2.3', '');
    my $r = $m->mask_batch(\@list);
    is_deeply($r, ['', 'NET4-001-IP001', ''], 'empty strings are valid');
    is_deeply(\@list, ['', '10.1.2.3', ''], 'batch input untouched');
    is(err_code(sub { $m->mask_batch(['a', undef]) }), 'BAD_ARGUMENT', 'undef element');
    is(err_code(sub { $m->mask_batch('x') }), 'BAD_ARGUMENT', 'not an array ref');
    for my $bad ('10.1.2.3:80', '[::1]', ' 10.1.2.3', '10.1.2.3/24', 'fe80::1%eth0', 'host') {
        is(err_code(sub { $m->mask_ip($bad) }), 'BAD_ARGUMENT', "mask_ip rejects decorated '$bad'");
    }
}

# 6. Literal generated labels in raw input.
{
    my $t = open_map(map_dir => newdir(), mode => 'token');
    is(err_code(sub { $t->mask_batch(['ok 10.1.1.1', 'saw IP4-000001 here']) }), 'RESERVED_LABEL', 'token label literal');
    is($t->lookup('10.1.1.1'), undef, 'rejected batch allocated nothing');
    is($t->mask_string('NET4-001-IP001 xIP4-000001'), 'NET4-001-IP001 xIP4-000001', 'other-mode labels pass in token mode');
    my $s = open_map(map_dir => newdir(), mode => 'subnet');
    is(err_code(sub { $s->mask_string('NET6-001-IP001') }), 'RESERVED_LABEL', 'subnet label literal');
}

# 7. Strict mode, statistics, close.
{
    my $m = open_map(map_dir => newdir(), strict => 1);
    is(err_code(sub { $m->mask_string('ok 10.1.1.1 bad 10.1.1.300') }), 'SUSPICIOUS_INPUT', 'strict rejects');
    is($m->lookup('10.1.1.1'), undef, 'strict rejection allocates nothing');
    my $n = open_map(map_dir => newdir());
    $n->mask_batch(['10.1.1.1 10.1.1.1 8.8.8.8 10.1.1.300', '10.1.1.2']);
    is_deeply($n->stats, { records => 2, matches => 4, preserved => 1, replacements => 3,
                           new_addresses => 2, new_synthetic => 0, commits => 1, suspicious => 1,
                           ignored => 0 }, 'stats');
    $n->close;
    $n->close;
    is(err_code(sub { $n->mask_string('x') }), 'CLOSED', 'closed instance refuses work');
}

done_testing;
