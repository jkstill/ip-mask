use strict;
use warnings;
use utf8;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/lib";
use TestUtil;
use Encode ();
use File::Copy qw(copy);
use Net::IP::Pseudonymizer;

sub open_map { Net::IP::Pseudonymizer->new(key => 'k', @_) }

sub stream {
    my ($m, $in) = @_;
    open my $ih, '<', \$in or die;
    my $out = '';
    open my $oh, '>', \$out or die;
    my $r = $m->mask_stream($ih, $oh);
    close $oh;
    return ($out, $r);
}

my $FIXTURE = "conn 10.1.2.3:1521\r\n[fd00::a]:443 8.8.8.8\n\nv 19.3.0.0.0 bad 10.1.2.300\nend 10.1.2.4. 10.1.2.3";

# Basic behaviour, statistics, final record without newline.
{
    my $m = open_map(map_dir => newdir(), mode => 'subnet');
    my ($out, $r) = stream($m, $FIXTURE);
    is($out, "conn NET4-001-IP001:1521\r\n[NET6-001-IP001]:443 8.8.8.8\n\nv 19.3.0.0.0 bad 10.1.2.300\nend NET4-001-IP002. NET4-001-IP001",
       'stream output');
    is_deeply($r, { records => 5, matches => 5, preserved => 1, replacements => 4,
                    new_addresses => 3, new_synthetic => 0, commits => 1, suspicious => 1,
                    ignored => 0 }, 'per-call stats');
    my (undef, $r2) = stream($m, $FIXTURE);
    is($r2->{commits}, 0, 'repeat pass commits nothing');
    is($m->stats->{records}, 10, 'cumulative stats');

    open my $ih, '<', \"10.9.9.9\n" or die;
    my $buf = '';
    open my $oh, '>', \$buf or die;
    $m->mask_stream($ih, $oh);
    ok(defined(fileno $ih) && defined(fileno $oh), 'caller handles stay open');
    is(err_code(sub { $m->mask_stream(undef, $oh) }), 'BAD_ARGUMENT', 'requires handles');
}

# Batch limits: records and bytes.
{
    my $m = open_map(map_dir => newdir(), batch_records => 2);
    my (undef, $r) = stream($m, join '', map { "10.0.0.$_\n" } 1 .. 5);
    is($r->{commits}, 3, 'batch_records splits commits');
    my $b = open_map(map_dir => newdir(), batch_bytes => 20);
    (undef, $r) = stream($b, join '', map { "10.0.0.$_\n" } 1 .. 5);    # 9 bytes each
    is($r->{commits}, 2, 'batch_bytes splits commits');
}

# Oversized records fail, complete or not.
{
    my $m = open_map(map_dir => newdir(), max_record_bytes => 16);
    is(err_code(sub { stream($m, "short 10.0.0.1\n" . ('x' x 40) . "\n") }), 'RECORD_TOO_LARGE', 'long line');
    is(err_code(sub { stream($m, 'y' x 40) }), 'RECORD_TOO_LARGE', 'long unterminated tail');
    local $Net::IP::Pseudonymizer::CHUNK_SIZE = 4;
    is(err_code(sub { stream($m, 'z' x 40) }), 'RECORD_TOO_LARGE', 'detected across chunks');
    is((stream($m, "exactly 16 bytes"))[0], 'exactly 16 bytes', 'limit itself is allowed');
}

# Character handles count UTF-8 bytes.
{
    my $m = open_map(map_dir => newdir(), max_record_bytes => 10);
    my $in = "ééééé\n";    # 5 characters, 10 bytes + newline
    open my $ih, '<:encoding(UTF-8)', \Encode::encode('UTF-8', $in) or die;
    my $out = '';
    open my $oh, '>', \$out or die;
    is(err_code(sub { $m->mask_stream($ih, $oh) }), 'RECORD_TOO_LARGE', 'UTF-8 length, not characters');
}

# String and stream output agree at every chunk split, from identical maps.
{
    my $seed = newdir();
    open_map(map_dir => $seed, mode => 'subnet')->mask_string('seed 10.1.2.3');
    my $base = map_file($seed);
    (my $name = $base) =~ s{.*/}{};

    my $fresh = sub {
        my $d = newdir();
        copy($base, "$d/$name") or die;
        chmod 0600, "$d/$name";
        return open_map(map_dir => $d, mode => 'subnet');
    };
    my $want = $fresh->()->mask_string($FIXTURE);
    my $bad  = 0;
    for my $chunk (1 .. length $FIXTURE) {
        local $Net::IP::Pseudonymizer::CHUNK_SIZE = $chunk;
        my ($got) = stream($fresh->(), $FIXTURE);
        $bad++, diag("chunk $chunk differs") if $got ne $want;
    }
    is($bad, 0, 'stream equals string at every chunk size 1..' . length $FIXTURE);
}

done_testing;
