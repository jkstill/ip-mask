package Net::IP::Pseudonymizer::Map;

# In-memory state of one collection: forward, reverse, group and
# occupied-output indexes, plus a staging overlay for one transaction.
# Also owns the canonical JSON serializer and the loader/validator.

use strict;
use warnings;
use Encode ();
use JSON::PP ();
use Net::IP::Pseudonymizer::Address
    qw(parse_ip canonical mask_prefix in_pool pool4_candidate next6 pool6_value);
use Net::IP::Pseudonymizer::Error qw(throw);

our $VERSION = '0.01';

use constant MAX_ID => 9_007_199_254_740_991;    # 2**53 - 1, exact in JSON

sub empty {
    my ($class, $key, $policy) = @_;
    return bless {
        key       => $key,
        policy    => $policy,
        revision  => 0,
        addr      => {},    # pk => {fam,id,gpk,gid,host,canon,syn}
        by_id     => { 4 => {}, 6 => {} },
        groups    => {},    # gpk => {id, cidr}
        gid       => { 4 => {}, 6 => {} },
        hosts     => {},    # gpk => {host => pk}
        syn       => {},    # synthetic pk => original pk
        next_id   => { 4 => 1, 6 => 1 },
        next_gid  => { 4 => 1, 6 => 1 },
        next_host => {},
        cur4      => 0,
        cur6      => "\0" x 12,
        pool_originals => 0,
    }, $class;
}

# ---- transactions ---------------------------------------------------------

sub stage {
    my ($m) = @_;
    return {
        addr      => {},
        groups    => {},
        syn       => {},
        next_id   => { %{ $m->{next_id} } },
        next_gid  => { %{ $m->{next_gid} } },
        next_host => {},
        cur4      => $m->{cur4},
        cur6      => $m->{cur6},
        new_addr  => 0,
        new_syn   => 0,
    };
}

sub entry {
    my ($m, $st, $pk) = @_;
    return ($st && $st->{addr}{$pk}) || $m->{addr}{$pk};
}

sub has_synthetic {
    my ($m, $st) = @_;
    return scalar(%{ $m->{syn} }) || ($st && scalar(%{ $st->{syn} }));
}

sub _check_id { $_[0] <= MAX_ID or throw('ID_OVERFLOW', 'identifier space exhausted') }

sub assign {
    my ($m, $st, $pk) = @_;
    my $f   = substr($pk, 0, 1);
    my $len = $m->{policy}{"prefix$f"};
    my $gpk = mask_prefix($pk, $len);
    my $g   = $st->{groups}{$gpk} || $m->{groups}{$gpk};
    unless ($g) {
        my $gid = $st->{next_gid}{$f};
        _check_id($gid);
        $g = $st->{groups}{$gpk} = { id => $gid, cidr => canonical($gpk) . "/$len" };
        $st->{next_gid}{$f} = $gid + 1;
    }
    my $host = exists $st->{next_host}{$gpk} ? $st->{next_host}{$gpk}
                                             : ($m->{next_host}{$gpk} || 1);
    my $id = $st->{next_id}{$f};
    _check_id($host);
    _check_id($id);
    $st->{next_host}{$gpk} = $host + 1;
    $st->{next_id}{$f}     = $id + 1;
    $st->{new_addr}++;
    return $st->{addr}{$pk} = {
        fam => $f, id => $id, gpk => $gpk, gid => $g->{id}, host => $host,
        canon => canonical($pk),
    };
}

sub assign_synthetic {
    my ($m, $st, $pk) = @_;
    my $e = $st->{addr}{$pk} ||= { %{ $m->{addr}{$pk} } };    # copy on write
    my $pres = $m->{policy}{preserve_pk};
    my $cand;
    while (1) {
        if ($e->{fam} eq '4') {
            $cand = pool4_candidate($st->{cur4}++);
        }
        else {
            my $c = next6($st->{cur6});
            $st->{cur6} = $c if defined $c;
            $cand = defined $c ? pool6_value($c) : undef;
        }
        throw('POOL_EXHAUSTED', 'no synthetic address remains for this key') unless defined $cand;
        last unless $pres->{$cand} || $m->{syn}{$cand} || $st->{syn}{$cand};
    }
    $e->{syn} = $cand;
    $st->{syn}{$cand} = $pk;
    $st->{new_syn}++;
}

sub merge {
    my ($m, $st) = @_;
    for my $gpk (keys %{ $st->{groups} }) {
        my $g = $m->{groups}{$gpk} = $st->{groups}{$gpk};
        $m->{gid}{ substr($gpk, 0, 1) }{ $g->{id} } = $gpk;
    }
    for my $pk (keys %{ $st->{addr} }) {
        my $e   = $st->{addr}{$pk};
        my $new = !$m->{addr}{$pk};
        $m->{addr}{$pk} = $e;
        next unless $new;
        $m->{by_id}{ $e->{fam} }{ $e->{id} } = $pk;
        $m->{hosts}{ $e->{gpk} }{ $e->{host} } = $pk;
        $m->{pool_originals}++ if in_pool($pk);
    }
    @{ $m->{syn} }{ keys %{ $st->{syn} } } = values %{ $st->{syn} };
    @{ $m->{next_host} }{ keys %{ $st->{next_host} } } = values %{ $st->{next_host} };
    $m->{$_} = $st->{$_} for qw(next_id next_gid cur4 cur6);
    $m->{revision} = $st->{revision} if defined $st->{revision};
}

# ---- labels ---------------------------------------------------------------

sub label {
    my ($m, $pk, $mode, $st) = @_;
    my $e = $m->entry($st, $pk) or return undef;
    return sprintf('IP%s-%06d', $e->{fam}, $e->{id}) if $mode eq 'token';
    return sprintf('NET%s-%03d-IP%03d', $e->{fam}, $e->{gid}, $e->{host}) if $mode eq 'subnet';
    return defined $e->{syn} ? canonical($e->{syn}) : undef;
}

sub reverse_label {
    my ($m, $s, $mode) = @_;
    return undef unless defined $s && !ref $s;
    my $pk;
    if ($mode eq 'token') {
        my ($f, $id) = $s =~ /\AIP([46])-([0-9]{1,16})\z/ or return undef;
        $pk = $m->{by_id}{$f}{ $id + 0 };
    }
    elsif ($mode eq 'subnet') {
        my ($f, $g, $h) = $s =~ /\ANET([46])-([0-9]{1,16})-IP([0-9]{1,16})\z/ or return undef;
        my $gpk = $m->{gid}{$f}{ $g + 0 } or return undef;
        $pk = $m->{hosts}{$gpk}{ $h + 0 };
    }
    else {
        my $spk = parse_ip($s) or return undef;
        $pk = $m->{syn}{$spk};
    }
    return undef unless defined $pk;
    my $l = $m->label($pk, $mode);
    return defined $l && $l eq $s ? $m->{addr}{$pk}{canon} : undef;
}

# True when every committed assignment in $old is unchanged in $m.
sub contains {
    my ($m, $old) = @_;
    for my $pk (keys %{ $old->{addr} }) {
        my ($o, $n) = ($old->{addr}{$pk}, $m->{addr}{$pk});
        return 0 unless $n && $n->{id} == $o->{id} && $n->{gid} == $o->{gid}
                       && $n->{host} == $o->{host};
        return 0 if defined $o->{syn} && (!defined $n->{syn} || $n->{syn} ne $o->{syn});
    }
    return 1;
}

# ---- serialization ----------------------------------------------------------

sub _q {
    my ($s) = @_;
    $s =~ s/(["\\])/\\$1/g;
    $s =~ s/([\x00-\x1f])/sprintf '\\u%04x', ord $1/ge;
    return qq{"$s"};
}

sub serialize {
    my ($m, $st, $rev) = @_;
    $rev = $m->{revision} unless defined $rev;
    my %addr = (%{ $m->{addr} },   $st ? %{ $st->{addr} }   : ());
    my %grp  = (%{ $m->{groups} }, $st ? %{ $st->{groups} } : ());
    my $P    = $m->{policy};

    my @a = map {
        my $e = $_;
        sprintf(qq|    "%s": {\n      "group": %d,\n      "host": %d,\n      "id": %d%s\n    }|,
            $e->{canon}, $e->{gid}, $e->{host}, $e->{id},
            defined $e->{syn} ? sprintf(qq|,\n      "synthetic": "%s"|, canonical($e->{syn})) : '');
    } sort { $a->{canon} cmp $b->{canon} } values %addr;
    my @g = map { sprintf qq|    "%s": %d|, $_->{cidr}, $_->{id} }
        sort { $a->{cidr} cmp $b->{cidr} } values %grp;

    my $out = "{\n"
      . '  "addresses": ' . (@a ? "{\n" . join(",\n", @a) . "\n  }" : '{}') . ",\n"
      . '  "groups": '    . (@g ? "{\n" . join(",\n", @g) . "\n  }" : '{}') . ",\n"
      . '  "key": ' . _q($m->{key}) . ",\n"
      . sprintf(qq|  "policy": {\n    "label_version": 1,\n    "mapped_preserve": true,\n|
              . qq|    "pool_version": 1,\n    "prefix4": %d,\n    "prefix6": %d,\n|
              . qq|    "preserve": [%s]\n  },\n  "revision": %d,\n  "schema": 1\n}\n|,
            $P->{prefix4}, $P->{prefix6},
            join(', ', map { qq|"$_"| } @{ $P->{preserve} }), $rev);
    return Encode::encode('UTF-8', $out);
}

# ---- loading and validation -----------------------------------------------

sub _corrupt { throw('MAP_CORRUPT', $_[0]) }

sub _int {
    my ($v, $zero_ok) = @_;
    return defined $v && !ref $v
        && ($zero_ok ? $v =~ /\A(?:0|[1-9][0-9]*)\z/ : $v =~ /\A[1-9][0-9]*\z/)
        && $v <= MAX_ID;
}

sub _str { defined $_[0] && !ref $_[0] }

sub _keys {
    my ($h, $what, $req, $opt) = @_;
    _corrupt("$what is not an object") unless ref $h eq 'HASH';
    my %ok = map { $_ => 1 } @$req, @{ $opt || [] };
    for (keys %$h) { _corrupt("$what has an unexpected field") unless $ok{$_} }
    for (@$req)    { _corrupt("$what is missing a field") unless exists $h->{$_} }
}

sub load {
    my ($class, $bytes, $key, $policy) = @_;
    my $d = eval { JSON::PP->new->utf8->decode($bytes) };
    _corrupt('map file is not valid JSON') unless defined $d;
    _keys($d, 'map', [qw(addresses groups key policy revision schema)]);
    _corrupt('schema is not an integer') unless _int($d->{schema});
    throw('MAP_SCHEMA', 'unsupported map schema') unless $d->{schema} == 1;
    _corrupt('key is not a string') unless _str($d->{key});
    throw('MAP_KEY_MISMATCH', 'map file belongs to a different key') unless $d->{key} eq $key;
    _corrupt('revision is not an integer') unless _int($d->{revision}, 1);

    my $p = $d->{policy};
    _keys($p, 'policy', [qw(label_version mapped_preserve pool_version prefix4 prefix6 preserve)]);
    _corrupt('policy has wrong types')
        unless _int($p->{label_version}) && _int($p->{pool_version})
        && _int($p->{prefix4}, 1) && _int($p->{prefix6}, 1)
        && JSON::PP::is_bool($p->{mapped_preserve})
        && ref $p->{preserve} eq 'ARRAY' && !grep { !_str($_) } @{ $p->{preserve} };
    throw('MAP_POLICY_MISMATCH', 'stored policy differs from the requested policy')
        unless $p->{label_version} == 1 && $p->{pool_version} == 1 && $p->{mapped_preserve}
        && $p->{prefix4} == $policy->{prefix4} && $p->{prefix6} == $policy->{prefix6}
        && join("\n", @{ $p->{preserve} }) eq join("\n", @{ $policy->{preserve} });

    my $m = $class->empty($key, $policy);
    $m->{revision} = $d->{revision} + 0;

    _corrupt('groups is not an object') unless ref $d->{groups} eq 'HASH';
    while (my ($cidr, $gid) = each %{ $d->{groups} }) {
        my ($txt, $len) = $cidr =~ m{\A([^/]+)/([0-9]+)\z} or _corrupt('invalid group');
        my $gpk = parse_ip($txt);
        _corrupt('invalid group') unless $gpk && canonical($gpk) eq $txt;
        my $f = substr($gpk, 0, 1);
        _corrupt('inconsistent group')
            unless $len eq $policy->{"prefix$f"} && mask_prefix($gpk, $len) eq $gpk;
        _corrupt('invalid group id') unless _int($gid) && !$m->{gid}{$f}{$gid};
        $m->{groups}{$gpk} = { id => $gid + 0, cidr => $cidr };
        $m->{gid}{$f}{$gid} = $gpk;
        $m->{next_gid}{$f} = $gid + 1 if $gid >= $m->{next_gid}{$f};
    }

    _corrupt('addresses is not an object') unless ref $d->{addresses} eq 'HASH';
    my $pres = $policy->{preserve_pk};
    while (my ($txt, $v) = each %{ $d->{addresses} }) {
        my $pk = parse_ip($txt);
        _corrupt('noncanonical address key') unless $pk && canonical($pk) eq $txt;
        _corrupt('preserved address has an assignment') if $pres->{$pk};
        _keys($v, 'address entry', [qw(group host id)], ['synthetic']);
        my $f = substr($pk, 0, 1);
        _corrupt('invalid or duplicate id') unless _int($v->{id}) && !$m->{by_id}{$f}{ $v->{id} };
        _corrupt('invalid group reference') unless _int($v->{group});
        my $gpk = $m->{gid}{$f}{ $v->{group} } or _corrupt('invalid group reference');
        _corrupt('address outside its group') unless mask_prefix($pk, $policy->{"prefix$f"}) eq $gpk;
        _corrupt('invalid or duplicate host') unless _int($v->{host}) && !$m->{hosts}{$gpk}{ $v->{host} };
        my $e = { fam => $f, id => $v->{id} + 0, gpk => $gpk, gid => $v->{group} + 0,
                  host => $v->{host} + 0, canon => $txt };
        if (exists $v->{synthetic}) {
            my $s   = $v->{synthetic};
            my $spk = _str($s) && parse_ip($s);
            _corrupt('invalid synthetic assignment')
                unless $spk && canonical($spk) eq $s && substr($spk, 0, 1) eq $f
                && in_pool($spk) && !$pres->{$spk} && !$m->{syn}{$spk};
            $e->{syn} = $spk;
            $m->{syn}{$spk} = $pk;
        }
        $m->{addr}{$pk} = $e;
        $m->{by_id}{$f}{ $e->{id} } = $pk;
        $m->{hosts}{$gpk}{ $e->{host} } = $pk;
        $m->{pool_originals}++ if in_pool($pk);
        $m->{next_id}{$f} = $e->{id} + 1 if $e->{id} >= $m->{next_id}{$f};
        $m->{next_host}{$gpk} = $e->{host} + 1 if $e->{host} >= ($m->{next_host}{$gpk} || 1);
    }
    _corrupt('original addresses overlap the synthetic pool')
        if $m->{pool_originals} && %{ $m->{syn} };

    # Byte-exact round trip: rejects duplicate keys, manual edits and any
    # formatting this module would not have written.
    _corrupt('map file is not in canonical form (duplicate keys or manual edits)')
        unless $m->serialize eq $bytes;
    return $m;
}

1;

__END__

=head1 NAME

Net::IP::Pseudonymizer::Map - internal mapping state and JSON format

=head1 DESCRIPTION

Internal to L<Net::IP::Pseudonymizer>. Validation rebuilds every index from
the decoded file, then serializes the result and requires it to equal the
file byte for byte. A JSON decoder silently keeps only the last of several
duplicate object keys; the round trip turns that, and any other edit, into a
C<MAP_CORRUPT> error instead of silent data loss.

=cut
