package Net::IP::Pseudonymizer::Address;

# Address parsing, canonical text forms, prefix grouping, synthetic pools
# and the candidate scanner. Internal keys are family-tagged packed bytes:
# "4" . 4 bytes or "6" . 16 bytes.

use strict;
use warnings;
use Socket qw(inet_pton AF_INET AF_INET6);
use Exporter 'import';

our $VERSION   = '0.01';
our @EXPORT_OK = qw(parse_ip canonical format_ip mask_prefix in_pool pool4_candidate
                    next6 pool6_value scan mapped_v4);

my $OCT = qr/(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])/;
my $V4  = qr/$OCT\.$OCT\.$OCT\.$OCT/;

# Characters that make a neighbouring run part of a longer identifier.
# Hex letters, digits, dots and colons are already part of a run.
my $IDCH = qr/[G-Zg-z_]/;

my $MAX_RUN = 100;

sub parse_ip {
    my ($s) = @_;
    return undef unless defined $s && !ref $s && $s =~ /\A[0-9A-Fa-f:.]+\z/;
    if (index($s, ':') < 0) {
        return undef unless $s =~ /\A$V4\z/;
        my $p = inet_pton(AF_INET, $s);
        return defined $p ? "4$p" : undef;
    }
    if (index($s, '.') >= 0) {
        my ($tail) = $s =~ /:([^:]*)\z/;
        return undef unless defined $tail && $tail =~ /\A$V4\z/;
    }
    my $p = inet_pton(AF_INET6, $s);
    return defined $p ? "6$p" : undef;
}

sub canonical {
    my ($pk) = @_;
    my $p = substr($pk, 1);
    return join '.', unpack 'C4', $p if substr($pk, 0, 1) eq '4';

    # RFC 5952: lowercase, no leading zeros, compress the longest run of
    # two or more zero groups (first run on ties), hexadecimal tails.
    my @h = unpack 'n8', $p;
    my ($bs, $bl, $i) = (-1, 0, 0);
    while ($i < 8) {
        if ($h[$i]) { $i++; next }
        my $j = $i;
        $j++ while $j < 8 && !$h[$j];
        ($bs, $bl) = ($i, $j - $i) if $j - $i > $bl;
        $i = $j;
    }
    my @x = map { sprintf '%x', $_ } @h;
    return join ':', @x if $bl < 2;
    return join(':', @x[0 .. $bs - 1]) . '::' . join(':', @x[$bs + $bl .. 7]);
}

# Text form for restored output. IPv4 has one form; IPv6 may be written
# compressed (canonical), full (eight groups) or padded (eight 4-digit groups).
sub format_ip {
    my ($pk, $style) = @_;
    return canonical($pk) if substr($pk, 0, 1) eq '4' || $style eq 'compressed';
    my $f = $style eq 'padded' ? '%04x' : '%x';
    return join ':', map { sprintf $f, $_ } unpack 'n8', substr($pk, 1);
}

sub mask_prefix {
    my ($pk, $len) = @_;
    my $p    = substr($pk, 1);
    my $rem  = $len % 8;
    my $mask = ("\xff" x int($len / 8)) . ($rem ? chr((0xff << (8 - $rem)) & 0xff) : '');
    $mask .= "\0" x (length($p) - length($mask));
    return substr($pk, 0, 1) . ($p & $mask);
}

sub mapped_v4 {
    my ($pk) = @_;
    return '6' . ("\0" x 10) . "\xff\xff" . substr($pk, 1);
}

# Synthetic candidates: RFC 5737 hosts .1-.254 in order, then RFC 3849
# 2001:db8::/32 with the low 96 bits counting up from 1.
my @POOL4  = ("\xc0\x00\x02", "\xc6\x33\x64", "\xcb\x00\x71");
my $POOL6  = "\x20\x01\x0d\xb8";
my $ZERO12 = "\0" x 12;

sub pool4_candidate {
    my ($i) = @_;
    return undef if $i >= 254 * @POOL4;
    return '4' . $POOL4[int($i / 254)] . chr($i % 254 + 1);
}

sub next6 {
    my @b = unpack 'C12', $_[0];
    for (my $i = 11; $i >= 0; $i--) {
        if ($b[$i] < 255) { $b[$i]++; return pack 'C12', @b }
        $b[$i] = 0;
    }
    return undef;
}

sub pool6_value { "6$POOL6$_[0]" }

sub in_pool {
    my ($pk) = @_;
    my $p = substr($pk, 1);
    if (substr($pk, 0, 1) eq '4') {
        my $o   = ord substr($p, 3, 1);
        my $net = substr($p, 0, 3);
        return $o >= 1 && $o <= 254 && grep { $_ eq $net } @POOL4;
    }
    return substr($p, 0, 4) eq $POOL6 && substr($p, 4) ne $ZERO12;
}

# Scanner. Returns ([[start, length, packed_key], ...], [[start, length], ...])
# for valid addresses and suspicious candidates.
#
# Heuristic: take maximal runs of [0-9A-Fa-f:.] that contain a dot or colon.
# Trailing dots (sentence ends) and a single trailing colon are dropped. A run
# is tried as a complete IPv6 address first, then as IPv4 followed by
# ":digits" (a port), then once more starting after its first single colon
# ("addr:10.1.2.3", "ID:fe80::1"). Dotted forms need exactly four decimal
# components. A run touching a letter or underscore is part of an identifier
# and is skipped, except that a separating colon counts as a boundary.
sub scan {
    my ($s) = @_;
    my @m;
    my @susp;
    my $n    = length $s;
    while ($s =~ /[0-9A-Fa-f.:]+/g) {
        my ($rs, $re) = ($-[0], $+[0]);
        next if $re - $rs < 2 || $re - $rs > $MAX_RUN;
        my $run = substr($s, $rs, $re - $rs);
        next unless $run =~ /[.:]/;
        my $okb = $rs == 0 || substr($s, $rs - 1, 1) !~ $IDCH;
        my $oka = $re >= $n || substr($s, $re, 1) !~ $IDCH;
        next unless $oka;
        if (my ($off, $len, $pk) = _interpret($run, $okb)) {
            push @m, [ $rs + $off, $len, $pk ];
        }
        elsif ($okb && _suspicious($run)) {
            push @susp, [ $rs, $re - $rs ];
        }
    }
    return (\@m, \@susp);
}

sub _interpret {
    my ($run, $okb) = @_;
    my @offs = $okb ? (0) : ();
    my $c    = index($run, ':');
    push @offs, $c + 1 if $c >= 0 && substr($run, $c + 1, 1) ne ':';
    for my $off (@offs) {
        my $span = substr($run, $off);
        $span =~ s/\.+\z//;
        $span =~ s/(?<!:):\z//;
        next if $span eq '';
        if (index($span, ':') >= 0) {
            if (my $pk = parse_ip($span)) { return ($off, length $span, $pk) }
            if ($span =~ /\A([0-9.]+):[0-9]*\z/) {
                my $v4 = $1;
                if (my $pk = parse_ip($v4)) { return ($off, length $v4, $pk) }
            }
        }
        elsif (my $pk = parse_ip($span)) {
            return ($off, length $span, $pk);
        }
    }
    return;
}

# Malformed candidates worth counting: four decimal components that fail
# validation, or colon forms containing "::" or seven or more colons.
sub _suspicious {
    my ($r) = @_;
    $r =~ s/\A:(?!:)//;
    $r =~ s/\.+\z//;
    $r = $1 if $r =~ /\A([0-9.]+):[0-9]*\z/;
    if (index($r, ':') < 0) {
        my @c = split /\./, $r, -1;
        return @c == 4 && !grep { !/\A[0-9]+\z/ } @c;
    }
    return index($r, '::') >= 0 || ($r =~ tr/://) >= 7;
}

1;

__END__

=head1 NAME

Net::IP::Pseudonymizer::Address - internal address helpers

=head1 DESCRIPTION

Internal to L<Net::IP::Pseudonymizer>. Parses and canonicalizes IPv4 and
IPv6 literals, computes prefix groups, enumerates synthetic pools and scans
text for address candidates. See L<Net::IP::Pseudonymizer/DETECTION> for the
scanning heuristic.

=cut
