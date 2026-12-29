use 5.016003;
use strict;
use warnings;
use ExtUtils::MakeMaker;

WriteMakefile(
    NAME             => 'Net::IP::Pseudonymizer',
    VERSION_FROM     => 'lib/Net/IP/Pseudonymizer.pm',
    ABSTRACT_FROM    => 'lib/Net/IP/Pseudonymizer.pm',
    AUTHOR           => 'Jared Still',
    LICENSE          => 'perl_5',
    MIN_PERL_VERSION => '5.016003',
    PREREQ_PM        => {
        'Digest::SHA' => 0,
        'Encode'      => 0,
        'Exporter'    => 0,
        'Fcntl'       => 0,
        'File::Temp'  => 0,
        'Getopt::Long' => 0,
        'IO::Handle'  => 0,
        'JSON::PP'    => '2.27',
        'Pod::Usage'  => 0,
        'Scalar::Util' => 0,
        'Socket'      => '1.94',
        'Time::HiRes' => 0,
    },
    TEST_REQUIRES => {
        'Test::More' => '0.88',
    },
    EXE_FILES        => ['bin/ipmask'],
    test => { TESTS => 't/*.t' },
);
