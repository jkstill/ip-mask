package Net::IP::Pseudonymizer::Error;

use strict;
use warnings;
use Exporter 'import';

our $VERSION   = '0.01';
our @EXPORT_OK = qw(throw);

use overload '""' => sub { "$_[0]{code}: $_[0]{message}" }, fallback => 1;

# Messages must never contain original addresses or input text.
sub throw {
    my ($code, $message) = @_;
    die bless { code => $code, message => $message }, __PACKAGE__;
}

sub code    { $_[0]{code} }
sub message { $_[0]{message} }

1;

__END__

=head1 NAME

Net::IP::Pseudonymizer::Error - exception objects with stable codes

=head1 SYNOPSIS

    use Scalar::Util qw(blessed);
    eval { $mask->mask_string($text); 1 } or do {
        my $e = $@;
        die $e unless blessed $e && $e->isa('Net::IP::Pseudonymizer::Error');
        warn $e->code, "\n";
    };

=head1 DESCRIPTION

Every error raised by L<Net::IP::Pseudonymizer> is an object of this class.
C<code> returns a stable upper-case identifier; C<message> returns a short
description that never contains original addresses or input text.
Stringification yields C<"CODE: message">.

=cut
