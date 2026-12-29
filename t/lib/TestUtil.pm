package TestUtil;

use strict;
use warnings;
use Exporter 'import';
use File::Temp qw(tempdir);
use Scalar::Util qw(blessed);

our @EXPORT = qw(newdir err_code map_file slurp spew);

# A fresh private map directory, removed at exit.
sub newdir { my $d = tempdir(CLEANUP => 1); chmod 0700, $d; return $d }

# Error code thrown by $code, or '' if it lived, or 'NONCODE' for plain dies.
sub err_code {
    my ($code) = @_;
    return '' if eval { $code->(); 1 };
    my $e = $@;
    return blessed $e && $e->can('code') ? $e->code : "NONCODE: $e";
}

sub map_file {
    my ($dir) = @_;
    my @f = glob "$dir/*.json";
    die "expected one map file, found " . @f unless @f == 1;
    return $f[0];
}

sub slurp { open my $fh, '<:raw', $_[0] or die $!; local $/; return scalar <$fh> }
sub spew  { open my $fh, '>:raw', $_[0] or die $!; print $fh $_[1]; close $fh or die $! }

1;
