#!/usr/bin/env perl

# Mask IP addresses in decoded Jira issues.
#
#   jira-mask.pl --map-dir DIR --key-map key-map.json [--mode token] issues.json > masked.json
#
# Input is a JSON array of issues as returned by the Jira REST API. The
# collection key for each issue comes from a trusted map of Jira project IDs
# to collection keys, never from ticket text; an unmapped project is an
# error. Text fields and Atlassian Document Format (ADF) text nodes are
# collected with their paths, masked in one batch per key and put back by
# index. Link and card URLs are included. Addresses that may be split across
# formatting nodes are reported on stderr by path for review. The input file
# is not modified.
#
# This example needs no Jira credentials. In a real pipeline, checkpoint the
# Jira cursor only after the sanitized destination accepts a batch, and use
# issue ID plus revision to deduplicate retries.

use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../lib";
use Getopt::Long;
use JSON::PP;
use Net::IP::Pseudonymizer;

my %o = (mode => 'token');
GetOptions(\%o, 'map-dir=s', 'key-map=s', 'mode=s') && $o{'map-dir'} && $o{'key-map'} && @ARGV == 1
    or die "usage: $0 --map-dir DIR --key-map FILE [--mode MODE] issues.json\n";

my $json    = JSON::PP->new->utf8->canonical->pretty;
my $keys    = $json->decode(slurp($o{'key-map'}));
my $issues  = $json->decode(slurp($ARGV[0]));

# Collect editable string slots per collection key.
my %slots;    # key => [ [container, field, path], ... ]
for my $i (0 .. $#$issues) {
    my $issue = $issues->[$i];
    my $pid   = $issue->{fields}{project}{id};
    my $key   = defined $pid ? $keys->{$pid} : undef;
    die "issue $issue->{id}: project has no trusted collection key\n" unless defined $key;
    my $f = $issue->{fields};
    my $list = $slots{$key} ||= [];
    for my $name (qw(summary environment description)) {
        walk($f, $name, "[$i].fields.$name", $list) if defined $f->{$name};
    }
    my $comments = $f->{comment} && $f->{comment}{comments} || [];
    for my $c (0 .. $#$comments) {
        walk($comments->[$c], 'body', "[$i].fields.comment.comments[$c].body", $list);
    }
}

# One batch per key; put results back by index. Reuse a small bounded set of
# instances and close evicted ones.
my (%cache, @lru);
for my $key (sort keys %slots) {
    my $list   = $slots{$key};
    my $mask   = instance($key);
    my $masked = $mask->mask_batch([ map { $_->[0]{ $_->[1] } } @$list ]);
    $list->[$_][0]{ $list->[$_][1] } = $masked->[$_] for 0 .. $#$list;
}
$_->close for values %cache;

print $json->encode($issues);

sub instance {
    my ($key) = @_;
    @lru = ((grep { $_ ne $key } @lru), $key);
    return $cache{$key} ||= do {
        if (keys %cache >= 4) {
            my $old = shift @lru;
            (delete $cache{$old})->close;
        }
        Net::IP::Pseudonymizer->new(map_dir => $o{'map-dir'}, key => $key, mode => $o{mode});
    };
}

# $holder->{$field} is a plain string or an ADF node.
sub walk {
    my ($holder, $field, $path, $list) = @_;
    my $v = $holder->{$field};
    if (!ref $v) { push @$list, [ $holder, $field, $path ] }
    elsif (ref $v eq 'HASH') { node($v, $path, $list) }
}

sub node {
    my ($v, $path, $list) = @_;
    if (($v->{type} || '') eq 'text' && defined $v->{text}) {
        push @$list, [ $v, 'text', "$path.text" ];
    }
    for my $m (0 .. $#{ $v->{marks} || [] }) {
        my $attrs = $v->{marks}[$m]{attrs};
        push @$list, [ $attrs, 'href', "$path.marks[$m].attrs.href" ]
            if $attrs && defined $attrs->{href};
    }
    push @$list, [ $v->{attrs}, 'url', "$path.attrs.url" ]
        if $v->{attrs} && defined $v->{attrs}{url} && !ref $v->{attrs}{url};
    my $content = ref $v->{content} eq 'ARRAY' ? $v->{content} : return;
    flag_splits($content, $path);
    for my $c (0 .. $#$content) {
        node($content->[$c], "$path.content[$c]", $list) if ref $content->[$c] eq 'HASH';
    }
}

# Report addresses found only when adjacent text nodes are joined.
sub flag_splits {
    my ($content, $path) = @_;
    my ($text, @ranges) = ('');
    for my $n (@$content) {
        next unless ref $n eq 'HASH' && ($n->{type} || '') eq 'text' && defined $n->{text};
        push @ranges, [ length $text, length($text) + length $n->{text} ];
        $text .= $n->{text};
    }
    return unless @ranges > 1;
    for my $s (@{ Net::IP::Pseudonymizer->address_spans($text) }) {
        my ($a, $b) = ($s->[0], $s->[0] + $s->[1]);
        next if grep { $a >= $_->[0] && $b <= $_->[1] } @ranges;
        print STDERR "review: address may be split across formatting nodes at $path\n";
    }
}

sub slurp {
    open my $fh, '<:raw', $_[0] or die "cannot open $_[0]: $!\n";
    local $/;
    return scalar <$fh>;
}
