use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/lib";
use TestUtil;
use Net::IP::Pseudonymizer;

my $TOOL = "$FindBin::Bin/../tools/suspicious-shapes.pl";
my $dir  = newdir();
my $text = "PL/SQL package SYS.DBMS_RCVMAN version 19.12.00.00 is too new\n"
         . "bad 10.1.2.300 and 010.1.2.3 near 10.1.2.3\n"
         . "version 19.12.00.00 again\n";
spew("$dir/in.log", $text);

my $out = `$^X $TOOL $dir/in.log`;
is($?, 0, 'tool runs');
my %shape = map { /^\s*(\d+)\s+(\S+)/ ? ($2 => $1) : () } split /\n/, $out;
is_deeply(\%shape, { '99.99.99.99' => 2, '99.9.9.999' => 1, '999.9.9.9' => 1 }, 'shapes and counts');
like($out, qr/99\.99\.99\.99\s+first at \Q$dir\E\/in\.log:1$/m, 'first occurrence location');
unlike($out, qr/10\.1\.2|19\.12/, 'no values in output');

my $m = Net::IP::Pseudonymizer->new(map_dir => $dir, key => 'k');
$m->mask_string($text);
my $total = 0;
$total += $_ for values %shape;
is($total, $m->stats->{suspicious}, 'total matches the module suspicious count');

done_testing;
