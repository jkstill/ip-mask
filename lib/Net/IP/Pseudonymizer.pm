package Net::IP::Pseudonymizer;

use 5.016003;
use strict;
use warnings;
use bytes ();
use Digest::SHA qw(sha256_hex);
use Encode ();
use IO::Handle ();
use Scalar::Util qw(openhandle);
use Net::IP::Pseudonymizer::Address qw(parse_ip canonical format_ip scan in_pool mapped_v4);
use Net::IP::Pseudonymizer::Error qw(throw);
use Net::IP::Pseudonymizer::Map;
use Net::IP::Pseudonymizer::Store;

our $VERSION = '0.01';

our @DEFAULT_PRESERVE = qw(
    0.0.0.0 127.0.0.1 :: ::1
    1.1.1.1 1.0.0.1
    2606:4700:4700::1111 2606:4700:4700::1001
    8.8.8.8 8.8.4.4
    2001:4860:4860::8888 2001:4860:4860::8844
);

our $CHUNK_SIZE = 65536;    # mask_stream read size; tests vary it

my %MODES = map { $_ => 1 } qw(token subnet synthetic);
my %IPV6_FORMATS = map { $_ => 1 } qw(compressed full padded);
my @POLICY_OPTS = qw(map_dir key prefix4 prefix6 preserve_add preserve_remove);
my %OPTS  = map { $_ => 1 } @POLICY_OPTS, qw(mode strict require_existing lock_timeout
                                             batch_records batch_bytes max_record_bytes
                                             ipv6_format ignore ignore_file);
my %LABEL_RE = (
    token  => qr/(?<![0-9A-Za-z_])IP[46]-[0-9]{6,}(?![0-9A-Za-z_])/,
    subnet => qr/(?<![0-9A-Za-z_])NET[46]-[0-9]{3,}-IP[0-9]{3,}(?![0-9A-Za-z_])/,
);
my @STATS = qw(records matches preserved replacements new_addresses
               new_synthetic commits suspicious ignored);
my @UNMASK_STATS = qw(records restored unknown);

sub default_preserve { return @DEFAULT_PRESERVE }

# Options shared by new and check_map. Returns (key, policy, stem).
sub _common {
    my ($o, $allowed) = @_;
    for (sort keys %$o) { throw('BAD_ARGUMENT', "unknown option '$_'") unless $allowed->{$_} }
    my $key = $o->{key};
    _check_key($key);
    throw('BAD_ARGUMENT', 'map_dir is required')
        unless defined $o->{map_dir} && !ref $o->{map_dir} && length $o->{map_dir};
    my $p4 = _prefix($o->{prefix4}, 24, 32,  'prefix4');
    my $p6 = _prefix($o->{prefix6}, 64, 128, 'prefix6');
    return ($key, _policy($p4, $p6, $o->{preserve_add}, $o->{preserve_remove}),
            sha256_hex(Encode::encode('UTF-8', $key)));
}

sub _posint {
    my ($v, $default, $name) = @_;
    return $default unless defined $v;
    throw('BAD_ARGUMENT', "$name must be a positive integer")
        unless !ref $v && $v =~ /\A[1-9][0-9]{0,15}\z/;
    return $v + 0;
}

sub new {
    my ($class, %o) = @_;
    my ($key, $policy, $stem) = _common(\%o, \%OPTS);
    my $mode = defined $o{mode} ? $o{mode} : 'token';
    throw('BAD_ARGUMENT', 'mode must be token, subnet or synthetic') unless $MODES{$mode};
    my $v6f = defined $o{ipv6_format} ? $o{ipv6_format} : 'compressed';
    throw('BAD_ARGUMENT', 'ipv6_format must be compressed, full or padded')
        unless !ref $v6f && $IPV6_FORMATS{$v6f};
    my $lt = defined $o{lock_timeout} ? $o{lock_timeout} : 30;
    throw('BAD_ARGUMENT', 'lock_timeout must be a nonnegative number')
        unless !ref $lt && $lt =~ /\A[0-9]+(?:\.[0-9]+)?\z/;

    my $self = bless {
        key      => $key,
        mode     => $mode,
        strict   => !!$o{strict},
        policy   => $policy,
        label_re => $LABEL_RE{$mode},
        pid      => $$,
        stats    => { map { $_ => 0 } @STATS },
        batch_records    => _posint($o{batch_records},    1000,       'batch_records'),
        batch_bytes      => _posint($o{batch_bytes},      1 << 20,    'batch_bytes'),
        max_record_bytes => _posint($o{max_record_bytes}, 16 << 20,   'max_record_bytes'),
        ipv6_format      => $v6f,
        ignore_re        => _ignore_re($o{ignore}, $o{ignore_file}),
    }, $class;
    $self->{store} = Net::IP::Pseudonymizer::Store->new(
        dir     => $o{map_dir},
        stem    => $stem,
        timeout => $lt,
    );
    $self->_locked(sub {
        my $bytes = $self->{store}->read;
        if (defined $bytes) {
            $self->{map} = Net::IP::Pseudonymizer::Map->load($bytes, $key, $self->{policy});
        }
        else {
            throw('MAP_MISSING', 'map file does not exist') if $o{require_existing};
            my $m = Net::IP::Pseudonymizer::Map->empty($key, $self->{policy});
            $self->{store}->write($m->serialize);
            $self->{map} = $m;
        }
        $self->_check_overlap;
    });
    return $self;
}

sub _check_key {
    my ($k) = @_;
    throw('BAD_KEY', 'key must be a nonempty string') unless defined $k && !ref $k && length $k;
    throw('BAD_KEY', 'key is not valid Unicode')
        unless eval { Encode::encode('UTF-8', $k, Encode::FB_CROAK | Encode::LEAVE_SRC); 1 };
    throw('BAD_KEY', 'key contains control characters') if $k =~ /\p{Cc}/;
    throw('BAD_KEY', 'key has leading or trailing whitespace') if $k =~ /\A\s|\s\z/;
}

sub _prefix {
    my ($v, $default, $max, $name) = @_;
    return $default unless defined $v;
    throw('BAD_ARGUMENT', "$name must be an integer from 0 to $max")
        unless !ref $v && $v =~ /\A[0-9]{1,3}\z/ && $v <= $max;
    return $v + 0;
}

# Ignore patterns from an array reference (strings or qr//) and from files
# (one pattern per line; blank lines and lines starting with # are skipped).
# Returns one combined regex, or undef when there are none.
sub _ignore_re {
    my ($list, $files) = @_;
    my @re;
    my $compile = sub {
        my ($p, $where) = @_;
        throw('BAD_ARGUMENT', "$where must be a string or a qr// regex")
            unless defined $p && (!ref $p || ref $p eq 'Regexp');
        my $re = eval { qr/$p/ } or throw('BAD_ARGUMENT', "$where is not a valid regular expression");
        push @re, $re;
    };
    if (defined $list) {
        throw('BAD_ARGUMENT', 'ignore must be an array reference') unless ref $list eq 'ARRAY';
        $compile->($list->[$_], 'ignore pattern ' . ($_ + 1)) for 0 .. $#$list;
    }
    for my $f (defined $files ? (ref $files eq 'ARRAY' ? @$files : $files) : ()) {
        throw('BAD_ARGUMENT', 'ignore_file must be a path or an array reference of paths')
            unless defined $f && !ref $f;
        open my $fh, '<:raw', $f or throw('BAD_ARGUMENT', "cannot read ignore file: $!");
        while (my $line = <$fh>) {
            $line =~ s/\r?\n\z//;
            next if $line =~ /\A\s*(?:#|\z)/;
            $compile->($line, "ignore file line $.");
        }
        CORE::close($fh);
    }
    return undef unless @re;
    my $all = join '|', @re;
    return qr/$all/;
}

sub _policy {
    my ($p4, $p6, $add, $remove) = @_;
    my %base = map { parse_ip($_) => 1 } @DEFAULT_PRESERVE;
    my (%a, %r);
    for ([ $add, \%a, 'preserve_add' ], [ $remove, \%r, 'preserve_remove' ]) {
        my ($list, $h, $name) = @$_;
        next unless defined $list;
        throw('BAD_ARGUMENT', "$name must be an array reference") unless ref $list eq 'ARRAY';
        for (@$list) {
            my $pk = parse_ip($_) or throw('BAD_ARGUMENT', "$name contains an invalid address");
            $h->{$pk} = 1;
        }
    }
    for (keys %a) {
        throw('BAD_ARGUMENT', 'an address is in both preserve_add and preserve_remove') if $r{$_};
    }
    $base{$_} = 1 for keys %a;
    delete $base{$_} for keys %r;
    my @sorted = sort keys %base;    # family tag, then packed bytes
    my %pk     = %base;
    $pk{ mapped_v4($_) } = 1 for grep { substr($_, 0, 1) eq '4' } @sorted;
    return {
        prefix4     => $p4,
        prefix6     => $p6,
        preserve    => [ map { canonical($_) } @sorted ],
        preserve_pk => \%pk,
    };
}

# ---- state helpers ----------------------------------------------------------

sub _usable {
    my ($self) = @_;
    throw('CLOSED', 'instance is closed') if $self->{closed};
    throw('FORKED', 'instance belongs to another process; construct a new one after fork')
        if $self->{pid} != $$;
}

sub _locked {
    my ($self, $code) = @_;
    my $st = $self->{store};
    $st->lock;
    my $ok  = eval { $code->(); 1 };
    my $err = $@;
    $st->unlock;
    die $err unless $ok;
}

sub _check_overlap {
    my ($self) = @_;
    throw('RESERVED_INPUT', 'existing mappings contain addresses inside the synthetic pool')
        if $self->{mode} eq 'synthetic' && $self->{map}{pool_originals};
}

# Under lock: reload if another writer replaced the snapshot.
sub _refresh {
    my ($self) = @_;
    my $st = $self->{store};
    return if $st->is_current;
    my $ok = eval {
        my $bytes = $st->read;
        throw('MAP_MISSING', 'map file disappeared after open') unless defined $bytes;
        my $new = Net::IP::Pseudonymizer::Map->load($bytes, $self->{key}, $self->{policy});
        throw('MAP_CONFLICT', 'map file no longer contains previously committed assignments')
            unless $new->contains($self->{map});
        $self->{map} = $new;
        $self->_check_overlap;
        1;
    };
    return if $ok;
    my $err = $@;
    $st->invalidate;    # never write over a snapshot that failed to load
    die $err;
}

# Allocate everything in @$order (packed keys, encounter order) that this
# mode cannot yet render. One lock, at most one snapshot write.
sub _commit {
    my ($self, $order, $where) = @_;
    my %r = (new_addresses => 0, new_synthetic => 0, commits => 0);
    $self->_locked(sub {
        $self->_refresh;
        my $m    = $self->{map};
        my $mode = $self->{mode};
        my $st   = $m->stage;
        for my $pk (@$order) {
            next if defined $m->label($pk, $mode, $st);
            throw('RESERVED_INPUT', "record $where->{$pk} contains an address reserved for synthetic output")
                if in_pool($pk) && ($mode eq 'synthetic' || $m->has_synthetic($st));
            $m->assign($st, $pk) unless $m->entry($st, $pk);
            $m->assign_synthetic($st, $pk) if $mode eq 'synthetic';
        }
        if ($st->{new_addr} || $st->{new_syn}) {
            $self->{store}->write($m->serialize($st, $m->{revision} + 1));
            $st->{revision} = $m->{revision} + 1;
            $r{commits} = 1;
        }
        $m->merge($st);
        $r{new_addresses} = $st->{new_addr};
        $r{new_synthetic} = $st->{new_syn};
    });
    return \%r;
}

sub _add_stats {
    my ($self, $c) = @_;
    $self->{stats}{$_} += $c->{$_} || 0 for @STATS;
}

# ---- public API -------------------------------------------------------------

sub mask_batch {
    my ($self, $list) = @_;
    $self->_usable;
    throw('BAD_ARGUMENT', 'mask_batch expects an array reference') unless ref $list eq 'ARRAY';
    for (@$list) {
        throw('BAD_ARGUMENT', 'mask_batch elements must be defined strings') unless defined && !ref;
    }
    my $m    = $self->{map};
    my $mode = $self->{mode};
    my $pres = $self->{policy}{preserve_pk};
    my %c    = map { $_ => 0 } @STATS;
    $c{records} = @$list;

    # Scan and validate everything before any allocation or output.
    my (@found, @order, %where, $ign_pool);
    for my $i (0 .. $#$list) {
        my $s = $list->[$i];
        throw('RESERVED_LABEL', "record $i contains a literal generated label")
            if $self->{label_re} && $s =~ $self->{label_re};
        my ($hits, $susp) = scan($s);
        if (my $ire = $self->{ignore_re}) {
            # Candidates wholly inside an ignored match are left alone. A
            # partial overlap is still masked: leaking is the worse outcome.
            my @ign;
            while ($s =~ /$ire/g) { push @ign, [ $-[0], $+[0] ] if $+[0] > $-[0] }
            my $inside = sub {
                my ($p, $l) = @_;
                for (@ign) { return 1 if $p >= $_->[0] && $p + $l <= $_->[1] }
                return 0;
            };
            $susp = [ grep { !$inside->(@$_) } @$susp ];
            my @keep;
            for my $h (@$hits) {
                if (!$inside->(@$h[0, 1])) { push @keep, $h; next }
                $c{ignored}++;
                $ign_pool = $i if !defined $ign_pool && in_pool($h->[2]) && !$pres->{ $h->[2] };
            }
            $hits = \@keep;
        }
        throw('SUSPICIOUS_INPUT', "record $i contains a malformed address candidate")
            if @$susp && $self->{strict};
        $c{suspicious} += @$susp;
        $c{matches}    += @$hits;
        for my $h (@$hits) {
            my $pk = $h->[2];
            if ($pres->{$pk}) { $c{preserved}++; $h->[3] = 1; next }
            next if exists $where{$pk} || defined $m->label($pk, $mode);
            $where{$pk} = $i;
            push @order, $pk;
        }
        $found[$i] = $hits;
    }
    # Ignored text is passed through raw, so it must not hold a synthetic-pool
    # address once synthetic output exists: unmasking would misread it.
    if (defined $ign_pool) {
        my $syn = $mode eq 'synthetic' || $m->has_synthetic;
        unless ($syn) {
            $self->_locked(sub { $self->_refresh });
            $m   = $self->{map};
            $syn = $m->has_synthetic;
        }
        throw('RESERVED_INPUT', "record $ign_pool contains an address reserved for synthetic output")
            if $syn;
    }
    if (@order) {
        my $r = $self->_commit(\@order, \%where);
        $c{$_} += $r->{$_} for keys %$r;
        $m = $self->{map};
    }

    # Output only after a durable commit; replace only original spans.
    my (%lab, @out);
    for my $i (0 .. $#$list) {
        my $s = $list->[$i];
        my ($pos, @parts) = (0);
        for my $h (@{ $found[$i] }) {
            next if $h->[3];
            my ($start, $len, $pk) = @$h;
            push @parts, substr($s, $pos, $start - $pos),
                ($lab{$pk} = defined $lab{$pk} ? $lab{$pk} : $m->label($pk, $mode));
            $pos = $start + $len;
            $c{replacements}++;
        }
        push @out, @parts ? join('', @parts, substr($s, $pos)) : "$s";
    }
    $self->_add_stats(\%c);
    return \@out;
}

sub mask_string {
    my ($self, $text) = @_;
    $self->_usable;
    throw('BAD_ARGUMENT', 'mask_string expects a defined string') unless defined $text && !ref $text;
    return $self->mask_batch([$text])->[0];
}

sub mask_ip {
    my ($self, $ip) = @_;
    $self->_usable;
    my $pk = parse_ip($ip) or throw('BAD_ARGUMENT', 'not a single bare IP address');
    return $ip if $self->{policy}{preserve_pk}{$pk};
    my $l = $self->{map}->label($pk, $self->{mode});
    return $l if defined $l;
    my $r = $self->_commit([$pk], { $pk => 0 });
    $self->_add_stats($r);
    return $self->{map}->label($pk, $self->{mode});
}

sub lookup {
    my ($self, $ip) = @_;
    $self->_usable;
    my $pk = parse_ip($ip) or throw('BAD_ARGUMENT', 'not a single bare IP address');
    return $ip if $self->{policy}{preserve_pk}{$pk};
    my $l = $self->{map}->label($pk, $self->{mode});
    return $l if defined $l;
    $self->_locked(sub { $self->_refresh });
    return $self->{map}->label($pk, $self->{mode});
}

sub reverse_lookup {
    my ($self, $alias) = @_;
    $self->_usable;
    my $ip = $self->{map}->reverse_label($alias, $self->{mode});
    return $ip if defined $ip;
    $self->_locked(sub { $self->_refresh });
    return $self->{map}->reverse_label($alias, $self->{mode});
}

# Newline-delimited records, batched; output written only after each batch
# has committed. No lock is held while reading or writing the handles.
sub mask_stream {
    my ($self, $in, $out) = @_;
    $self->_usable;
    my %before = %{ $self->{stats} };
    $self->_stream($in, $out, sub { $self->mask_batch($_[0]) });
    return { map { $_ => $self->{stats}{$_} - $before{$_} } @STATS };
}

sub unmask_stream {
    my ($self, $in, $out) = @_;
    $self->_usable;
    my %c = map { $_ => 0 } @UNMASK_STATS;
    $self->_stream($in, $out, sub {
        my ($res, $k) = $self->_unmask($_[0]);
        $c{$_} += $k->{$_} for @UNMASK_STATS;
        $res;
    });
    return \%c;
}

# Shared record reader: $process maps an array ref of records to outputs.
sub _stream {
    my ($self, $in, $out, $process) = @_;
    throw('BAD_ARGUMENT', 'stream methods expect open input and output handles')
        unless openhandle($in) && openhandle($out);
    my ($maxrec, $maxn, $maxb) = @$self{qw(max_record_bytes batch_records batch_bytes)};
    my (@batch, $bbytes);
    $bbytes = 0;

    my $flush = sub {
        return unless @batch;
        my $res = $process->(\@batch);
        @batch  = ();
        $bbytes = 0;
        (print {$out} @$res) && $out->flush or throw('IO_ERROR', "cannot write output: $!");
    };
    my $add = sub {
        my $len = bytes::length($_[0]);    # UTF-8 length for character strings
        throw('RECORD_TOO_LARGE', 'record exceeds max_record_bytes') if $len > $maxrec;
        push @batch, $_[0];
        $bbytes += $len;
        $flush->() if @batch >= $maxn || $bbytes >= $maxb;
    };

    my ($buf, $scan) = ('', 0);
    while (1) {
        my $n = read $in, $buf, $CHUNK_SIZE, length $buf;
        throw('IO_ERROR', "cannot read input: $!") unless defined $n;
        my $start = 0;
        while ((my $nl = index $buf, "\n", $scan) >= 0) {
            $add->(substr $buf, $start, $nl + 1 - $start);
            $start = $scan = $nl + 1;
        }
        substr($buf, 0, $start, '') if $start;
        $scan = length $buf;
        throw('RECORD_TOO_LARGE', 'record exceeds max_record_bytes')
            if bytes::length($buf) > $maxrec;
        last unless $n;
    }
    $add->($buf) if length $buf;
    $flush->();
}

# Restore canonical originals for this mode's substitutes. Read-only: never
# allocates or writes. Unknown substitutes are left as they are and counted.
sub unmask_string {
    my ($self, $text) = @_;
    $self->_usable;
    throw('BAD_ARGUMENT', 'unmask_string expects a defined string') unless defined $text && !ref $text;
    my ($res, $c) = $self->_unmask([$text]);
    return wantarray ? ($res->[0], $c) : $res->[0];
}

sub unmask_batch {
    my ($self, $list) = @_;
    $self->_usable;
    my ($res, $c) = $self->_unmask($list);
    return wantarray ? ($res, $c) : $res;
}

sub _unmask {
    my ($self, $list) = @_;
    throw('BAD_ARGUMENT', 'expected an array reference of defined strings')
        unless ref $list eq 'ARRAY' && !grep { !defined || ref } @$list;
    my $mode = $self->{mode};
    my $re   = $LABEL_RE{$mode};

    # Substitute spans: generated labels, or synthetic-pool addresses. Raw
    # input can contain neither (RESERVED_LABEL, RESERVED_INPUT), so every
    # such span in masked text came from this key and mode.
    my (@found, %want);
    for my $i (0 .. $#$list) {
        my $s = $list->[$i];
        my @spans;
        if ($re) {
            while ($s =~ /$re/g) { push @spans, [ $-[0], $+[0] - $-[0] ] }
        }
        else {
            my ($hits) = scan($s);
            my $pres = $self->{policy}{preserve_pk};
            @spans = map { [ @$_[0, 1] ] } grep { in_pool($_->[2]) && !$pres->{ $_->[2] } } @$hits;
        }
        $want{ substr $s, $_->[0], $_->[1] } = undef for @spans;
        $found[$i] = \@spans;
    }
    my $v6f     = $self->{ipv6_format};
    my $resolve = sub {
        for (keys %want) {
            my $orig = $self->{map}->reverse_label($_, $mode);
            $orig = format_ip(parse_ip($orig), $v6f) if defined $orig && $v6f ne 'compressed';
            $want{$_} = $orig;
        }
    };
    $resolve->();
    if (grep { !defined } values %want) {    # maybe assigned by another process
        $self->_locked(sub { $self->_refresh });
        $resolve->();
    }

    my %c = (records => scalar @$list, restored => 0, unknown => 0);
    my @out;
    for my $i (0 .. $#$list) {
        my $s = $list->[$i];
        my ($pos, @parts) = (0);
        for my $sp (@{ $found[$i] }) {
            my $orig = $want{ substr $s, $sp->[0], $sp->[1] };
            unless (defined $orig) { $c{unknown}++; next }
            push @parts, substr($s, $pos, $sp->[0] - $pos), $orig;
            $pos = $sp->[0] + $sp->[1];
            $c{restored}++;
        }
        push @out, @parts ? join('', @parts, substr($s, $pos)) : "$s";
    }
    return (\@out, \%c);
}

sub stats {
    my ($self) = @_;
    return { %{ $self->{stats} } };
}

# Spans [start, length] of valid address literals in $text, preserved or
# not. For callers that must detect addresses split across rich-text nodes.
sub address_spans {
    my ($class, $text) = @_;
    throw('BAD_ARGUMENT', 'address_spans expects a defined string') unless defined $text && !ref $text;
    my ($hits) = scan($text);
    return [ map { [ $_->[0], $_->[1] ] } @$hits ];
}

# Read-only validation of a stored map against a policy. Takes no lock and
# creates no files; snapshots are replaced atomically, so a read is complete.
sub check_map {
    my ($class, %o) = @_;
    my ($key, $policy, $stem) = _common(\%o, { map { $_ => 1 } @POLICY_OPTS });
    my $store = Net::IP::Pseudonymizer::Store->new(dir => $o{map_dir}, stem => $stem, readonly => 1);
    my $bytes = $store->read;
    throw('MAP_MISSING', 'map file does not exist') unless defined $bytes;
    my $m = Net::IP::Pseudonymizer::Map->load($bytes, $key, $policy);
    $store->close;
    my @fam = map { substr($_, 0, 1) } keys %{ $m->{addr} };
    return {
        revision  => $m->{revision},
        ipv4      => scalar(grep { $_ eq '4' } @fam),
        ipv6      => scalar(grep { $_ eq '6' } @fam),
        groups    => scalar(keys %{ $m->{groups} }),
        synthetic => scalar(keys %{ $m->{syn} }),
    };
}

sub close {
    my ($self) = @_;
    return if $self->{closed};
    $self->{store}->close if $self->{store};
    delete @$self{qw(store map)};
    $self->{closed} = 1;
    return;
}

1;

__END__

=encoding utf8

=head1 NAME

Net::IP::Pseudonymizer - consistent, reversible pseudonyms for IP literals in text

=head1 SYNOPSIS

    use Net::IP::Pseudonymizer;

    my $mask = Net::IP::Pseudonymizer->new(
        map_dir => '/srv/private/ip-maps',
        key     => 'customer-42/project-7',
        mode    => 'subnet',
        prefix4 => 24,
        prefix6 => 64,
    );

    my $clean = $mask->mask_string($text);
    my $alias = $mask->mask_ip('10.23.33.124');
    my $prior = $mask->lookup('10.23.33.124');
    my $ip    = $mask->reverse_lookup($alias);
    my $batch = $mask->mask_batch([$summary, $description, @comments]);
    my $stats = $mask->mask_stream(\*STDIN, \*STDOUT);
    $mask->close;

=head1 DESCRIPTION

Replaces literal IPv4 and IPv6 addresses in text with stable substitutes.
Identity is one collection key plus one address. Every occurrence in a
collection receives the same substitute for a given mode across documents,
processes and restarts, and two different addresses never share a
substitute within that collection. Different keys are independent and may
reuse labels.

This is pseudonymization of literal IP addresses only. Hostnames, encoded
strings, credentials, email addresses and other identifiers need separate
handling. It does not make data anonymous.

=head1 MODES

=over 4

=item token (default)

C<IP4-000001>, C<IP6-000001>: one increasing ID per family. Discloses the
least topology.

=item subnet

C<NET4-001-IP002>: a network ID from masking the address with C<prefix4> or
C<prefix6>, and a host ID local to that network. The prefix is a grouping
assumption: two hosts in one group may belong to different real subnets.
A CIDR suffix in the text never changes grouping or identity.

=item synthetic

Documentation addresses: C<192.0.2.1-254>, C<198.51.100.1-254>,
C<203.0.113.1-254>, then C<2001:db8::1> upward for IPv6. The default IPv4
pool holds 762 addresses per key. Synthetic results preserve syntax only and
convey no routing, prefix alignment or network membership.

=back

Padding widths are minima: host 1000 renders as C<IP1000>. All modes of one
key share one map file; IDs are assigned on first sight in any mode and
never change or get recycled.

=head1 CONSTRUCTOR

=head2 new(%options)

=over 4

=item map_dir (required)

An existing directory owned by the current user and not writable by group
or others.

=item key (required)

The collection key: a nonempty, case-sensitive Unicode character string
without control characters or surrounding whitespace. Use stable client or
project IDs, never text taken from a ticket. The map file is named after the
SHA-256 of the UTF-8 key; the key itself is stored inside the file and
verified on every load.

=item mode

C<token>, C<subnet> or C<synthetic>. Default C<token>.

=item prefix4, prefix6

Grouping prefixes, 0..32 and 0..128. Defaults 24 and 64.

=item preserve_add, preserve_remove

Array references of addresses to add to or remove from
L</default_preserve>. An address in both lists is an error. Preserved
addresses are left exactly as written and get no IDs. The IPv4-mapped IPv6
form of each preserved IPv4 address is preserved too.

=item strict

When true, a malformed address candidate (see L</DETECTION>) raises
C<SUSPICIOUS_INPUT> before any output.

=item ignore, ignore_file

Text to leave untouched. C<ignore> is an array reference of patterns
(strings or C<qr//> objects); C<ignore_file> is a path, or an array
reference of paths, to files holding one pattern per line (blank lines and
lines starting with C<#> are skipped). An address wholly inside a match is not
masked and is counted as C<ignored>; a malformed candidate wholly inside a
match is not counted as suspicious. A candidate only partly inside a match is still
masked. Patterns are not part of the stored policy and may change between
runs. Ignored text is still checked for literal labels and synthetic-pool
addresses, so unmasking stays exact. A pattern broad enough to cover real
addresses leaves them unmasked: treat patterns as a disclosure decision.

    ignore => [ q{(?i)\bversion\s+[0-9.]+} ]   # Oracle version strings

=item require_existing

When true, a missing map file raises C<MAP_MISSING> instead of creating an
empty map.

=item lock_timeout

Seconds to wait for the collection lock. Default 30.

=item ipv6_format

How the unmask methods write restored IPv6 addresses: C<compressed>
(default, canonical C<fe80::>), C<full> (eight groups,
C<fe80:0:0:0:0:0:0:0>, the form Oracle Clusterware logs use) or C<padded>
(eight four-digit groups). Masking and the map are unaffected.

=item batch_records, batch_bytes, max_record_bytes

Limits for C<mask_stream>: a batch is committed after 1,000 records or
1 MiB, whichever comes first; a single record larger than 16 MiB raises
C<RECORD_TOO_LARGE>. Bytes are counted as UTF-8 length for character
strings.

=back

The prefixes and the preservation set form the collection's policy, which is
stored in the map. Opening an existing map with a different policy raises
C<MAP_POLICY_MISMATCH>. Changing policy needs an explicit migration or a new
key.

=head1 METHODS

=head2 mask_string($text)

Returns a new string with every non-preserved address replaced. Byte strings
stay byte strings; character strings stay character strings.

=head2 mask_batch(\@strings)

Returns a new array reference in input order. All strings are scanned and
validated first, new addresses are committed in one transaction, and only
then is output produced. Empty strings are valid. Caller data is not
modified.

=head2 mask_ip($ip)

Masks exactly one bare address. Brackets, ports, prefixes, zones and
surrounding whitespace are rejected with C<BAD_ARGUMENT>. A preserved
address returns itself.

=head2 lookup($ip)

Like C<mask_ip> but never allocates. Returns undef when the address has no
substitute in this mode yet.

=head2 reverse_lookup($substitute)

Returns the canonical original address for an exact substitute produced in
this instance's mode, or undef. Restrict to trusted callers.

=head2 mask_stream($in, $out)

Reads newline-delimited records from C<$in> in fixed-size chunks, masks them
in batches and prints each batch to C<$out> after its commit. A final record
without a newline is processed and written without one. Handles belong to
the caller and stay open; their layers decide byte or character semantics.
Read and write errors raise C<IO_ERROR>. Returns a hash reference of counts
for this call, with the same names as L</stats>.

Output is written batch by batch, so on failure the batches already
committed may be visible downstream. No lock is held while waiting for
input or writing output. A failed write can leave unused committed mappings;
rerunning the same raw input reuses them.

=head2 unmask_string($text)

Returns C<$text> with this mode's substitutes replaced by the original
addresses.

=head2 unmask_batch(\@strings)

The same for an array reference of strings; returns a new array reference.

=head2 unmask_stream($in, $out)

The same for newline-delimited records read from C<$in> and written to
C<$out>.

All three rebuild text masked earlier by this key and mode: every substitute of this
instance's mode is replaced by its original address. Brackets, ports, CIDR
suffixes, zone IDs and preserved addresses were never changed, so they come
back as they were. These methods never allocate and never write the map.

    my $original = $mask->unmask_string($masked);
    my ($text, $counts) = $mask->unmask_string($masked);   # restored, unknown

C<unmask_batch> returns a new array reference. In list context both return
a second value, a hash reference with C<records>, C<restored> and C<unknown>
counts. C<unmask_stream> reads and writes like L</"mask_stream($in, $out)">
and returns those counts.

Limits:

=over 4

=item *

The map stores no spellings. Restored IPv6 addresses take the form set by
C<ipv6_format>, canonical by default: C<FD00::A> is restored as C<fd00::a>.
A source that writes IPv6 one way throughout is recreated exactly by
choosing that form; a source mixing forms is not.

=item *

Use the same key and mode that produced the text. Substitutes of another
mode, and substitutes this map does not know (wrong key, or text edited
after masking), are left unchanged and counted as C<unknown>.

=item *

Recognition is exact: raw input can never contain this mode's labels
(C<RESERVED_LABEL>) or synthetic-pool addresses (C<RESERVED_INPUT>), so
every match in masked text is a substitute.

=back

Like C<reverse_lookup>, unmasking discloses the originals: restrict it to
trusted callers.

=head2 stats

Returns a hash reference of cumulative counts: C<records>, C<matches>,
C<preserved>, C<replacements>, C<new_addresses>, C<new_synthetic>,
C<commits>, C<suspicious>, C<ignored>. Never contains text or addresses.

=head2 default_preserve

Returns a copy of the default preservation list.

=head2 address_spans($text)

Class method. Returns an array reference of C<[start, length]> pairs for
every valid address literal in C<$text>, preserved or not, using the same
detection as masking. Useful for finding addresses split across rich-text
nodes.

=head2 check_map(%options)

Class method. Validates a stored map read-only, without locking or creating
files. Takes C<map_dir>, C<key>, C<prefix4>, C<prefix6>, C<preserve_add> and
C<preserve_remove>, which must match the stored policy. Returns a hash
reference with C<revision>, C<ipv4>, C<ipv6>, C<groups> and C<synthetic>
counts, or raises the same errors as loading.

=head2 close

Releases the lock file and in-memory state. Idempotent; any later call
raises C<CLOSED>. Nothing is written at destruction.

=head1 DETECTION

Candidates are maximal runs of hex digits, dots and colons that contain a
dot or colon, validated with C<Socket::inet_pton>. No DNS or network calls
are made.

=over 4

=item *

A run is tried as a complete IPv6 address first, then as IPv4 followed by
C<:digits> (a port), then once more starting after its first single colon,
so C<addr:10.1.2.3> and C<ID:fe80::1> are found.

=item *

Trailing dots (sentence ends) and one trailing colon are not part of the
address. IPv4 needs exactly four decimal octets 0..255 without leading
zeros. Five-component versions such as C<19.3.0.0.0> are ignored.

=item *

A run touching a letter or underscore is treated as part of an identifier
and skipped.

=item *

Valid bare IPv6 is taken as a complete address: C<fd00::1:443> is one
address. A port on IPv6 needs brackets. Short hex words such as C<a::b> are
valid IPv6 and will be masked.

=item *

A valid four-component version such as C<19.0.0.1> is indistinguishable
from an address and is masked. Skip known version fields with C<ignore>
patterns (C<--ignore> in C<ipmask>), or in the caller.

=item *

Four decimal components that fail validation (C<10.1.2.300>,
C<010.1.2.3>) and colon forms with C<::> or seven or more colons that fail
validation are left intact and counted as suspicious.

=back

Only the address span is replaced. Brackets, ports, CIDR suffixes, zone IDs
(which may reveal interface names), punctuation and line endings are kept.

=head1 RESERVED INPUT

In synthetic mode, and in every mode once a key has any synthetic
assignment, a non-preserved input address inside a synthetic pool raises
C<RESERVED_INPUT>. Opening a key in synthetic mode whose map already holds
such an original also raises C<RESERVED_INPUT>. Use token or subnet mode for
text that contains documentation addresses.

In token and subnet mode, input containing a literal label of that mode's
form raises C<RESERVED_LABEL>. All input is treated as raw: the module never
infers that text was already masked.

=head1 STORAGE

Files C<< <sha256-of-key>.json >> and C<< <same>.lock >> live in C<map_dir>,
mode 0600. Each transaction takes an exclusive C<flock> on the lock file,
reloads the map if another writer replaced it, writes a temporary file,
C<fsync>s it, renames it over the map and C<fsync>s the directory. New
substitutes are returned only after that commit. A read-only repeat pass
neither locks nor writes.

On load the file is fully validated and then reserialized; it must match
byte for byte. This rejects duplicate JSON keys (which a decoder would
silently collapse), manual edits and foreign formatting. Nothing is ever
repaired, truncated or reset.

The map is sensitive: it reverses every substitute. Do not edit it while in
use. Independent clones of a map cannot coordinate through local locks.

=head1 ERRORS

Errors are L<Net::IP::Pseudonymizer::Error> objects with these codes:
C<BAD_ARGUMENT>, C<BAD_KEY>, C<BAD_MAP_DIR>, C<BAD_MAP_FILE>,
C<MAP_MISSING>, C<MAP_CORRUPT>, C<MAP_SCHEMA>, C<MAP_KEY_MISMATCH>,
C<MAP_POLICY_MISMATCH>, C<MAP_CONFLICT>, C<MAP_IO_ERROR> (map or lock
file), C<LOCK_TIMEOUT>, C<IO_ERROR> (stream handles), C<RECORD_TOO_LARGE>,
C<COMMIT_UNCERTAIN>, C<ID_OVERFLOW>, C<POOL_EXHAUSTED>, C<RESERVED_INPUT>,
C<RESERVED_LABEL>, C<SUSPICIOUS_INPUT>, C<CLOSED>, C<FORKED>.

After C<COMMIT_UNCERTAIN> the next call reloads the map before doing
anything else. Instances must not be shared across C<fork>; construct a new
one in the child.

=cut
