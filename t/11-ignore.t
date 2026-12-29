use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/lib";
use TestUtil;
use Net::IP::Pseudonymizer;

sub open_map { Net::IP::Pseudonymizer->new(key => 'k', map_dir => newdir(), @_) }

my $VERSION_RE = '(?i)\bversion\s+[0-9.]+';
my $TEXT = "PL/SQL package SYS.DBMS_RCVMAN version 19.12.00.00 is too new\n"
         . "Version 19.12.0.0 installed on 10.1.2.3\n";

# Without patterns: the padded version is suspicious, the plain one is masked.
{
    my $m = open_map();
    is($m->mask_string($TEXT),
       "PL/SQL package SYS.DBMS_RCVMAN version 19.12.00.00 is too new\nVersion IP4-000001 installed on IP4-000002\n",
       'without ignore, a valid version is masked');
    is($m->stats->{suspicious}, 1, 'and a padded version is suspicious');
}

# With a pattern: versions untouched, real addresses still masked.
{
    my $m = open_map(ignore => [$VERSION_RE], strict => 1);
    is($m->mask_string($TEXT),
       "PL/SQL package SYS.DBMS_RCVMAN version 19.12.00.00 is too new\nVersion 19.12.0.0 installed on IP4-000001\n",
       'versions ignored, address masked');
    my $s = $m->stats;
    is($s->{suspicious}, 0, 'ignored text is not suspicious, so strict passes');
    is($s->{ignored}, 1, 'ignored valid address-like spans are counted');
    is($s->{matches}, 1, 'ignored spans are not matches');
    is($m->lookup('19.12.0.0'), undef, 'no ID allocated for ignored text');

    open my $ih, '<', \$TEXT or die;
    open my $oh, '>', \my $out or die;
    my $r = $m->mask_stream($ih, $oh);
    is($out, "PL/SQL package SYS.DBMS_RCVMAN version 19.12.00.00 is too new\nVersion 19.12.0.0 installed on IP4-000001\n",
       'mask_stream honours ignore patterns');
    is($r->{ignored}, 1, 'per-call ignored count');
}

# Pattern forms, multiple patterns, partial overlap, zero-length matches.
{
    my $m = open_map(ignore => [ qr/OID [0-9.]+/, 'build\s+\S+', '' ]);
    is($m->mask_string('OID 1.3.6.1 build 10.0.0.9 host 10.0.0.1'), 'OID 1.3.6.1 build 10.0.0.9 host IP4-000001',
       'qr// and string patterns; empty pattern ignores nothing');
    my $p = open_map(ignore => ['host 10\.1']);
    is($p->mask_string('host 10.1.2.3'), 'host IP4-000001', 'partial overlap is still masked');
    is($p->stats->{ignored}, 0, 'partial overlap is not counted as ignored');
}

# Ignore files: comments, blank lines, CRLF; error reporting.
{
    my $dir = newdir();
    spew("$dir/ign", "# Oracle version strings\r\n\r\n   \n$VERSION_RE\r\n  # indented comment\nbuild\\s+\\S+\n");
    my $m = open_map(ignore_file => "$dir/ign", ignore => ['OID [0-9.]+']);
    is($m->mask_string('version 19.0.0.1 build 10.0.0.9 OID 1.3.6.1 at 10.0.0.1'),
       'version 19.0.0.1 build 10.0.0.9 OID 1.3.6.1 at IP4-000001', 'file and list patterns combine');
    spew("$dir/two", "x[0-9]+\n");
    my $t = open_map(ignore_file => [ "$dir/ign", "$dir/two" ]);
    is($t->mask_string('x10.0.0.1 version 1.2.3.4'), 'x10.0.0.1 version 1.2.3.4', 'several files');

    spew("$dir/bad", "# fine\nok\n(unclosed\n");
    my $e = eval { open_map(ignore_file => "$dir/bad"); 1 } ? undef : $@;
    is($e && $e->code, 'BAD_ARGUMENT', 'invalid pattern in file');
    like("$e", qr/ignore file line 3/, 'error names the line');
    is(err_code(sub { open_map(ignore_file => "$dir/missing") }), 'BAD_ARGUMENT', 'missing file');
    is(err_code(sub { open_map(ignore => 'x') }), 'BAD_ARGUMENT', 'ignore must be an array reference');
    is(err_code(sub { open_map(ignore => [ [] ]) }), 'BAD_ARGUMENT', 'pattern must be a string or regex');
    is(err_code(sub { open_map(ignore => ['(?{ 1 })']) }), 'BAD_ARGUMENT', 'code blocks are rejected');
}

# Reserved checks still cover ignored text, so unmasking stays exact.
{
    my $t = open_map(mode => 'token', ignore => ['note: .*']);
    is(err_code(sub { $t->mask_string('note: saw IP4-000001') }), 'RESERVED_LABEL', 'labels inside ignored text are rejected');

    my $dir = newdir();
    my $s = Net::IP::Pseudonymizer->new(key => 'k', map_dir => $dir, mode => 'synthetic', ignore => ['doc \S+']);
    is(err_code(sub { $s->mask_string('doc 192.0.2.7') }), 'RESERVED_INPUT', 'pool address inside ignored text, synthetic mode');

    my $tok = Net::IP::Pseudonymizer->new(key => 'k', map_dir => $dir, mode => 'token', ignore => ['doc \S+']);
    is($tok->mask_string('doc 192.0.2.7 on 10.0.0.1'), 'doc 192.0.2.7 on IP4-000001', 'allowed while no synthetic output exists');
    $s->mask_string('10.0.0.2');    # first synthetic assignment, by another instance
    is(err_code(sub { $tok->mask_string('doc 192.0.2.8') }), 'RESERVED_INPUT', 'rejected once synthetic output exists');
}

done_testing;
