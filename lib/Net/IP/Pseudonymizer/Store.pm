package Net::IP::Pseudonymizer::Store;

# File storage for one collection: sidecar flock, snapshot identity,
# durable atomic replacement. Knows nothing about the JSON contents.

use strict;
use warnings;
use Fcntl qw(O_RDONLY O_RDWR O_CREAT O_NOFOLLOW O_NONBLOCK LOCK_EX LOCK_NB LOCK_UN);
use File::Temp ();
use IO::Handle ();
use Time::HiRes ();
use Net::IP::Pseudonymizer::Error qw(throw);

our $VERSION = '0.01';

sub new {
    my ($class, %a) = @_;
    my $dir = $a{dir};
    my @st  = stat $dir;
    throw('BAD_MAP_DIR', 'map directory does not exist or is not accessible') unless @st;
    throw('BAD_MAP_DIR', 'map_dir is not a directory') unless -d _;
    throw('BAD_MAP_DIR', 'map directory is not owned by the current user') unless $st[4] == $>;
    throw('BAD_MAP_DIR', 'map directory is writable by group or others') if $st[2] & 022;

    my $self = bless {
        dir     => $dir,
        stem    => $a{stem},
        json    => "$dir/$a{stem}.json",
        timeout => $a{timeout},
    }, $class;
    return $self if $a{readonly};    # validation only: no lock file, no writes
    my $lfh;
    unless (sysopen($lfh, "$dir/$a{stem}.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK, 0600)) {
        throw('BAD_MAP_FILE', 'lock file is a symbolic link') if $!{ELOOP};
        throw('MAP_IO_ERROR', "cannot open lock file: $!");
    }
    _check_fh($lfh, 'lock file');
    $self->{lfh} = $lfh;
    return $self;
}

sub _check_fh {
    my ($fh, $what) = @_;
    my @s = stat $fh;
    throw('BAD_MAP_FILE', "$what is not a regular file") unless -f _;
    throw('BAD_MAP_FILE', "$what is not owned by the current user") unless $s[4] == $>;
    throw('BAD_MAP_FILE', "$what is writable by group or others") if $s[2] & 022;
}

sub lock {
    my ($self) = @_;
    my $deadline = Time::HiRes::time() + $self->{timeout};
    until (flock $self->{lfh}, LOCK_EX | LOCK_NB) {
        throw('MAP_IO_ERROR', "cannot lock map: $!") unless $!{EWOULDBLOCK} || $!{EAGAIN} || $!{EINTR};
        throw('LOCK_TIMEOUT', 'timed out waiting for the map lock')
            if Time::HiRes::time() >= $deadline;
        Time::HiRes::sleep(0.02);
    }
    $self->{locked} = 1;
}

sub unlock {
    my ($self) = @_;
    return unless $self->{locked};
    flock $self->{lfh}, LOCK_UN;
    $self->{locked} = 0;
}

# Returns the snapshot bytes, or undef when the file does not exist.
# Holds the descriptor so its inode cannot be reused while it is current.
sub read {
    my ($self) = @_;
    $self->invalidate;
    my $fh;
    unless (sysopen($fh, $self->{json}, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)) {
        return undef if $!{ENOENT};
        throw('BAD_MAP_FILE', 'map file is a symbolic link') if $!{ELOOP};
        throw('MAP_IO_ERROR', "cannot open map file: $!");
    }
    _check_fh($fh, 'map file');
    binmode $fh;
    my ($data, $buf) = ('', '');
    while (1) {
        my $n = sysread $fh, $buf, 1 << 20;
        throw('MAP_IO_ERROR', "cannot read map file: $!") unless defined $n;
        last unless $n;
        $data .= $buf;
    }
    $self->_hold($fh);
    return $data;
}

sub _hold {
    my ($self, $fh) = @_;
    my @s = stat $fh;
    $self->{ident} = "$s[0]:$s[1]";
    $self->{rfh}   = $fh;
}

# Test hook: called with a point name (write, sync, rename, dirsync); a die
# there simulates a failure at that point. Never set in production.
our $FAULT;
sub _fault { $FAULT->($_[0]) if $FAULT }

sub invalidate { delete @{ $_[0] }{qw(ident rfh)} }

sub is_current {
    my ($self) = @_;
    return 0 unless defined $self->{ident};
    my @s = lstat $self->{json} or return 0;
    return "$s[0]:$s[1]" eq $self->{ident};
}

sub write {
    my ($self, $bytes) = @_;
    my $tmp = eval {
        File::Temp->new(DIR => $self->{dir}, TEMPLATE => "$self->{stem}.XXXXXXXX",
                        SUFFIX => '.tmp', UNLINK => 0);
    } or throw('MAP_IO_ERROR', 'cannot create temporary map file');
    my $tname = $tmp->filename;
    my $ok = eval {
        binmode $tmp;
        _fault(q{write});
        my $off = 0;
        while ($off < length $bytes) {
            my $n = syswrite $tmp, $bytes, length($bytes) - $off, $off;
            die "write: $!\n" unless defined $n;
            $off += $n;
        }
        _fault(q{sync});
        $tmp->sync  or die "sync: $!\n";
        CORE::close($tmp) or die "close: $!\n";
        1;
    };
    unless ($ok) {
        (my $why = $@) =~ s/\n\z//;
        unlink $tname;
        throw('MAP_IO_ERROR', "cannot write map file ($why)");
    }
    unless (eval { _fault(q{rename}); 1 } && rename $tname, $self->{json}) {
        (my $why = $@ || "$!") =~ s/\n\z//;
        unlink $tname;
        throw('MAP_IO_ERROR', "cannot replace map file ($why)");
    }

    # The new snapshot is visible. Failures from here on leave the commit
    # uncertain: drop the identity so the next transaction reloads.
    $self->invalidate;
    my $ok2 = eval {
        _fault(q{dirsync});
        sysopen(my $dh, $self->{dir}, O_RDONLY) or die;
        $dh->sync or die;
        CORE::close($dh);
        sysopen(my $fh, $self->{json}, O_RDONLY | O_NOFOLLOW) or die;
        $self->_hold($fh);
        1;
    };
    throw('COMMIT_UNCERTAIN', 'map file was replaced but durability could not be confirmed')
        unless $ok2;
}

sub close {
    my ($self) = @_;
    $self->unlock;
    $self->invalidate;
    CORE::close(delete $self->{lfh}) if $self->{lfh};
}

1;

__END__

=head1 NAME

Net::IP::Pseudonymizer::Store - internal file storage and locking

=head1 DESCRIPTION

Internal to L<Net::IP::Pseudonymizer>. One exclusive C<flock> on a stable
sidecar F<.lock> file guards each transaction. Snapshots are replaced by
writing a temporary file in the same directory, C<fsync>, C<rename> and an
C<fsync> of the directory. The identity (device and inode) of the snapshot a
process last read is compared under lock to detect replacement by another
writer.

=cut
