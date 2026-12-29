#!/usr/bin/env perl

# Report the shapes of candidates that ipmask counts as "suspicious".
#
#   perl tools/suspicious-shapes.pl [--top N] FILE...
#
# Uses the module's own scanner, so the counts match "ipmask --stats" when
# no ignore patterns are given. Prints shapes only (digits become 9, hex
# letters become x), never the values, with a count and the file and line
# of the first occurrence. The output is safe to share; inspect an example
# line privately, for example with: sed -n 'LINEp' FILE
#
# Typical use: find recurring formats, such as version strings, that
# inflate the suspicious count, then exclude them with --ignore or
# --ignore-file. Ignore patterns are not applied here.

use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../lib";
use Getopt::Long;
use Net::IP::Pseudonymizer::Address qw(scan);

my $top = 20;
GetOptions('top=i' => \$top) && @ARGV
    or die "usage: $0 [--top N] FILE...\n";

my (%count, %first);
while (my $line = <>) {
    my (undef, $susp) = scan($line);
    for (@$susp) {
        (my $shape = substr($line, $_->[0], $_->[1])) =~ tr/0-9a-fA-F/9999999999xxxxxxxxxxxx/;
        $count{$shape}++;
        $first{$shape} = "$ARGV:$." unless defined $first{$shape};
    }
}
continue {
    close ARGV if eof;    # restart line numbers for each file
}

my @shapes = sort { $count{$b} <=> $count{$a} || $a cmp $b } keys %count;
splice @shapes, $top if @shapes > $top;
printf "%8d  %-24s first at %s\n", $count{$_}, $_, $first{$_} for @shapes;
print "no suspicious candidates\n" unless @shapes;
