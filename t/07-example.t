use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/lib";
use TestUtil;
use JSON::PP;

my $EX     = "$FindBin::Bin/../examples";
my $dir    = newdir();
my $before = slurp("$EX/sample-issues.json");

my $cmd = join ' ', map { "'$_'" } $^X, "$EX/jira-mask.pl", '--map-dir', $dir,
    '--key-map', "$EX/key-map.json", "$EX/sample-issues.json";
my $json = `$cmd 2>$dir/err`;
is($?, 0, 'example runs');
my $out = JSON::PP->new->utf8->decode($json);

my $f = $out->[0]{fields};
is($f->{summary}, 'Listener on IP4-000001:1521 refusing connections', 'summary');
is($f->{environment}, 'Primary IP4-000001, standby IP4-000002, DNS 8.8.8.8', 'environment');
my $p0 = $f->{description}{content}[0]{content};
is($p0->[0]{text}, 'tnsnames entry: (HOST=IP4-000001)(PORT=1521). Status page: ', 'ADF text node');
is($p0->[1]{marks}[0]{attrs}{href}, 'http://IP4-000001:8080/status', 'link href');
is($f->{comment}{comments}[0]{body}{content}[0]{content}[0]{text},
   'App tier [IP6-000001]:443 also affected.', 'comment body');
is($out->[1]{fields}{summary}, 'Route flap between IP4-000001 and IP4-000002', 'independent key for second project');
like(slurp("$dir/err"), qr/split across formatting nodes at \[0\]\.fields\.description\.content\[1\]/,
     'split address flagged by path');
is(slurp("$EX/sample-issues.json"), $before, 'original issues unchanged');

done_testing;
