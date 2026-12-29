use strict;
use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/lib";
use TestUtil;
use Net::IP::Pseudonymizer;

my $KEY = 'customer-42/project-7';
my @SHORT = (preserve_remove => [qw(1.1.1.1 1.0.0.1 2606:4700:4700::1111 2606:4700:4700::1001
                                    8.8.8.8 8.8.4.4 2001:4860:4860::8888 2001:4860:4860::8844)]);

sub open_map { Net::IP::Pseudonymizer->new(key => $KEY, @_) }

sub revision { slurp(map_file($_[0])) =~ /"revision": (\d+)/ ? $1 : -1 }

# The spec example, written in canonical (sorted) form.
my $EXAMPLE = <<'JSON';
{
  "addresses": {
    "10.23.33.124": {
      "group": 1,
      "host": 1,
      "id": 1,
      "synthetic": "192.0.2.1"
    }
  },
  "groups": {
    "10.23.33.0/24": 1
  },
  "key": "customer-42/project-7",
  "policy": {
    "label_version": 1,
    "mapped_preserve": true,
    "pool_version": 1,
    "prefix4": 24,
    "prefix6": 64,
    "preserve": ["0.0.0.0", "127.0.0.1", "::", "::1"]
  },
  "revision": 1,
  "schema": 1
}
JSON

{
    my $dir = newdir();
    my $m = open_map(map_dir => $dir, mode => 'synthetic', @SHORT);
    is(revision($dir), 0, 'empty map initialized at revision 0');
    is($m->mask_ip('10.23.33.124'), '192.0.2.1', 'assign');
    is(slurp(map_file($dir)), $EXAMPLE, 'file matches the documented format');
    is((stat map_file($dir))[2] & 07777, 0600, 'map file mode 0600');
    is((stat((glob "$dir/*.lock")[0]))[2] & 07777, 0600, 'lock file mode 0600');

    # Read-only repeat pass: no write, no revision change.
    my $ino = (stat map_file($dir))[1];
    $m->mask_string('again 10.23.33.124') for 1 .. 3;
    is(revision($dir), 1, 'no revision change on repeat pass');
    is((stat map_file($dir))[1], $ino, 'no snapshot rewrite on repeat pass');
    is($m->stats->{commits}, 1, 'one commit so far');
    $m->mask_batch([ map { "10.1.0.$_" } 1 .. 50 ]);
    is(revision($dir), 2, 'one snapshot write per changed batch');
    $m->close;
}

# Corruption and policy checks on load.
my %INJECT = (
    'invalid JSON'      => [ sub { $_[0] =~ s/\}\n\z// },                            'MAP_CORRUPT' ],
    'duplicate key'     => [ sub { $_[0] =~ s/(  "addresses": \{\n)/$1    "10.23.33.124": {\n      "group": 1,\n      "host": 1,\n      "id": 2\n    },\n/ }, 'MAP_CORRUPT' ],
    'reformatted'       => [ sub { $_[0] =~ s/"id": 1/"id":1/ },                     'MAP_CORRUPT' ],
    'string id'         => [ sub { $_[0] =~ s/"id": 1/"id": "1"/ },                  'MAP_CORRUPT' ],
    'unknown field'     => [ sub { $_[0] =~ s/("id": 1)/$1,\n      "x": 1/ },        'MAP_CORRUPT' ],
    'noncanonical key'  => [ sub { $_[0] =~ s/"10\.23\.33\.124"/"10.23.33.0124"/ },   'MAP_CORRUPT' ],
    'wrong group'       => [ sub { $_[0] =~ s{"10\.23\.33\.0/24"}{"10.23.34.0/24"} }, 'MAP_CORRUPT' ],
    'bad synthetic'     => [ sub { $_[0] =~ s/"192\.0\.2\.1"/"10.0.0.1"/ },          'MAP_CORRUPT' ],
    'schema 2'          => [ sub { $_[0] =~ s/"schema": 1/"schema": 2/ },            'MAP_SCHEMA' ],
    'other key'         => [ sub { $_[0] =~ s/customer-42/customer-43/ },            'MAP_KEY_MISMATCH' ],
    'policy prefix'     => [ sub { $_[0] =~ s/"prefix4": 24/"prefix4": 16/ },        'MAP_POLICY_MISMATCH' ],
);
for my $name (sort keys %INJECT) {
    my $dir = newdir();
    open_map(map_dir => $dir, mode => 'synthetic', @SHORT)->mask_ip('10.23.33.124');
    my $file = map_file($dir);
    my $txt  = slurp($file);
    $INJECT{$name}[0]->($txt) or die "injection '$name' did not apply";
    spew($file, $txt);
    is(err_code(sub { open_map(map_dir => $dir, mode => 'synthetic', @SHORT) }), $INJECT{$name}[1], "load rejects: $name");
    is(slurp($file), $txt, "rejected file left untouched: $name");
}

# File system hazards.
{
    my $dir = newdir();
    open_map(map_dir => $dir)->close;
    my $file = map_file($dir);
    rename $file, "$file.real" or die;
    symlink "$file.real", $file or die;
    is(err_code(sub { open_map(map_dir => $dir) }), 'BAD_MAP_FILE', 'symlinked map refused');

    my $d2 = newdir();
    chmod 0770, $d2;
    is(err_code(sub { open_map(map_dir => $d2) }), 'BAD_MAP_DIR', 'group-writable directory refused');
    is(err_code(sub { open_map(map_dir => newdir(), require_existing => 1) }), 'MAP_MISSING', 'require_existing');
}

# Another writer's commit is picked up; disappearance and rollback are errors.
{
    my $dir = newdir();
    my $a = open_map(map_dir => $dir);
    my $b = open_map(map_dir => $dir);
    is($a->mask_ip('10.0.0.1'), 'IP4-000001', 'writer A');
    is($b->mask_ip('10.0.0.2'), 'IP4-000002', 'writer B reloads before allocating');
    is($b->lookup('10.0.0.1'), 'IP4-000001', 'B sees A');
    is($a->reverse_lookup('IP4-000002'), '10.0.0.2', 'A reverse-resolves B');

    my $old = slurp(map_file($dir));
    $a->mask_ip('10.0.0.3');
    is($b->lookup('10.0.0.3'), 'IP4-000003', 'B refreshes on lookup miss');
    my $file = map_file($dir);
    unlink $file;
    spew("$file.new", $old);
    chmod 0600, "$file.new";
    rename "$file.new", $file;
    is(err_code(sub { $b->mask_ip('10.0.0.9') }), 'MAP_CONFLICT', 'rolled-back map detected');
    is(err_code(sub { $b->mask_ip('10.0.0.9') }), 'MAP_CONFLICT', 'and keeps failing');
    is(slurp($file), $old, 'rolled-back map not overwritten');

    unlink $file;
    is(err_code(sub { $a->mask_ip('10.0.0.8') }), 'MAP_MISSING', 'disappearance after open');
}

# Identifier overflow fails before allocation.
{
    my $dir = newdir();
    open_map(map_dir => $dir)->mask_ip('10.0.0.1');
    my $file = map_file($dir);
    my $txt = slurp($file);
    $txt =~ s/"id": 1/"id": 9007199254740991/ or die;
    spew($file, $txt);
    my $m = open_map(map_dir => $dir);
    is($m->lookup('10.0.0.1'), 'IP4-9007199254740991', 'large id loads');
    is(err_code(sub { $m->mask_ip('10.0.0.2') }), 'ID_OVERFLOW', 'overflow detected');
    is(slurp($file), $txt, 'map unchanged after overflow');
}

done_testing;
