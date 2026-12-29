# Net::IP::Pseudonymizer and ipmask

Replace literal IPv4 and IPv6 addresses in text with consistent, reversible
pseudonyms. Every occurrence of an address within one *collection key*
(for example a customer or project ID) gets the same substitute across
documents, processes and restarts, and two different addresses never share
a substitute within that key.

This is pseudonymization of literal IP addresses only. Hostnames, encoded
strings, credentials, email addresses and other identifiers need separate
handling. It does not make data anonymous.

## Requirements and installation

Perl 5.16.3 or newer on Linux. Only core modules are used (`JSON::PP`,
`Socket`, `Digest::SHA`, `Encode`, `Fcntl`, `File::Temp`, `IO::Handle`,
`Time::HiRes`).

```bash
perl Makefile.PL
make
make test
make install
```

## Quick start

```bash
mkdir -p "$HOME/private/ipmaps" && chmod 700 "$HOME/private/ipmaps"

ipmask --map-dir "$HOME/private/ipmaps" --key ACME --mode token < tickets.txt > masked.txt
ipmask --map-dir "$HOME/private/ipmaps" --key ACME --mode subnet --prefix4 24 --prefix6 64 alert.log
ipmask --map-dir "$HOME/private/ipmaps" --key ACME --mode synthetic --stats listener.log
ipmask --map-dir "$HOME/private/ipmaps" --key ACME --check-map
```

```perl
use Net::IP::Pseudonymizer;

my $mask = Net::IP::Pseudonymizer->new(
    map_dir => '/srv/private/ip-maps',
    key     => 'customer-42/project-7',
    mode    => 'subnet',
);
my $clean = $mask->mask_string($text);
my $batch = $mask->mask_batch([$summary, $description, @comments]);
my $ip    = $mask->reverse_lookup('NET4-001-IP002');
$mask->close;
```

Full API documentation: `perldoc Net::IP::Pseudonymizer`; CLI: `ipmask --help`.

## Modes

The same input in each mode, on a fresh map:

| Input | token | subnet | synthetic |
|---|---|---|---|
| 10.23.33.124:1521 | IP4-000001:1521 | NET4-001-IP001:1521 | 192.0.2.1:1521 |
| 10.23.33.125/27 | IP4-000002/27 | NET4-001-IP002/27 | 192.0.2.2/27 |
| 10.45.67.124 | IP4-000003 | NET4-002-IP001 | 192.0.2.3 |
| [fd00::a]:443 | [IP6-000001]:443 | [NET6-001-IP001]:443 | [2001:db8::1]:443 |
| 10.23.33.124 | IP4-000001 | NET4-001-IP001 | 192.0.2.1 |

- **token** (default): the least topology disclosed.
- **subnet**: groups hosts by `prefix4`/`prefix6` (default /24 and /64). The
  prefix is a grouping assumption, not knowledge of the real network.
- **synthetic**: RFC 5737 and RFC 3849 documentation addresses. The IPv4 pool
  holds 762 addresses per key; when it runs out the batch fails with
  `POOL_EXHAUSTED` and nothing is emitted. Raw input inside those ranges is
  rejected (`RESERVED_INPUT`) once a key uses synthetic mode, so use token or
  subnet mode for text containing documentation addresses.

All modes of one key share one map, so switching modes never changes earlier
assignments. Padding widths are minima (`NET4-001-IP1000` after 999 hosts).

## Restoring original text

Masked text can be turned back into the original with the same map, key and
mode (and the same policy options):

```bash
ipmask --map-dir "$HOME/private/ipmaps" --key ACME --mode subnet --unmask masked.txt > restored.txt
ipmask --map-dir "$HOME/private/ipmaps" --key ACME --mode subnet --unmask --ipv6-format full crs.masked > crs.log
```

```perl
my $original = $mask->unmask_string($masked);
my ($text, $counts) = $mask->unmask_string($masked);   # restored, unknown
my $list     = $mask->unmask_batch(\@masked_fields);
my $counts   = $mask->unmask_stream(\*STDIN, \*STDOUT);
```

Unmasking only reads the map; it never creates or changes it. Ports,
brackets, CIDR suffixes, zone IDs, preserved addresses and all other text
come back exactly. IPv4 addresses are always restored exactly. IPv6 addresses
are restored in canonical form by default (`FD00::A` returns as `fd00::a`);
the map stores no spellings. Choose another form with `--ipv6-format`
(`ipv6_format` in the API): `full` gives `fe80:0:0:0:0:0:0:0`, as Oracle
Clusterware logs write it, and `padded` gives `fe80:0000:0000:...`. A source
that writes IPv6 one way throughout is recreated exactly; a source mixing
forms is not. Substitutes the map does not know (wrong key or mode, edited
text) are left unchanged, counted, and reported as a warning by `ipmask`.

Matching is exact because raw input can never contain that mode's labels or,
for synthetic mode, documentation-pool addresses: those are rejected when
masking (`RESERVED_LABEL`, `RESERVED_INPUT`). Anyone with read access to the
map can reverse the masking, so protect the map directory accordingly.

## Preservation

These addresses are left as written by default: `0.0.0.0 127.0.0.1 :: ::1`,
the Cloudflare and Google public resolvers, and the IPv4-mapped IPv6 forms of
the IPv4 entries. Adjust with `--preserve-add` and `--preserve-remove` (or the
`preserve_add`/`preserve_remove` constructor options). Whole ranges are never
exempt. The prefixes and preservation set are stored as the key's policy;
later runs, including `--check-map`, must pass the same values. Changing policy
needs a new key.

## Detection

Candidates are runs of hex digits, dots and colons validated with
`Socket::inet_pton`; no DNS or network calls are made. Only the address span
is replaced: brackets, ports, CIDR suffixes, zone IDs, punctuation and line
endings are kept. Known limits:

- A four-component version such as `19.0.0.1` looks like an address and is
  masked, and a padded one such as `19.12.00.00` is counted as suspicious.
  Five-component versions such as `19.3.0.0.0` are ignored. Skip known
  version fields with ignore patterns (below).
- Valid bare IPv6 is one address: `fd00::1:443` is not a port. Short hex words
  such as `a::b` are valid IPv6 and are masked.
- Malformed candidates (`10.1.2.300`, `010.1.2.3`, `fe80::1::2`) are left
  intact and counted as `suspicious`; `--strict` rejects them instead.
- Zone IDs (`%eth0`) are kept and may reveal interface names.

### Ignore patterns

Text matching a Perl regular expression can be left untouched with
`--ignore REGEX` or `--ignore-file FILE` (both repeatable; constructor
options `ignore` and `ignore_file`). An address wholly inside a match is not
masked and is counted as `ignored`; a malformed candidate inside a match is
not counted as suspicious, so `--strict` no longer stops on it.

```bash
ipmask --map-dir "$HOME/private/ipmaps" --key ACME --mode subnet \
    --ignore-file oracle.ignore --stats alert_cdb2.log > alert_cdb2.masked
```

`oracle.ignore`, one pattern per line, `#` for comments:

```
# Oracle version strings, e.g. "DBMS_RCVMAN version 19.12.00.00"
(?i)\bversion\s+[0-9.]+
```

- An address that only partly overlaps a match is still masked.
- Patterns are not stored in the map and can change between runs.
- Ignored text is still rejected if it contains a literal label or, once a
  key uses synthetic mode, a documentation-pool address, so unmasking stays
  exact.
- To find formats worth ignoring, run `perl tools/suspicious-shapes.pl FILE`:
  it lists the shapes of suspicious candidates (for example `99.99.99.99`)
  with counts and a first line number, without printing any values.
- Patterns are a disclosure decision, like the preservation list: a greedy
  pattern such as `version .*` swallows the rest of the line, including any
  real address on it. Prefer narrow patterns and check the `ignored` count.

## Storage and safety

- Maps live in `map_dir` as `<sha256-of-key>.json` with a `.lock` sidecar,
  mode 0600. The directory must be owned by you and not writable by group or
  others. The hashed file name does not hide the file contents.
- The map reverses every substitute: treat it and any Git history of it as
  sensitive.
- Each batch is committed (temp file, fsync, rename, directory fsync) before
  any of its substitutes are written out. A read-only repeat pass neither
  locks nor writes.
- Loading validates everything and requires the file to reserialize byte for
  byte, so duplicate JSON keys, manual edits and merge leftovers are rejected
  (`MAP_CORRUPT`). Nothing is ever repaired or reset. Validate a map with
  `ipmask --check-map`.
- Concurrent processes on one host coordinate through `flock`. Independent
  clones of a map directory cannot coordinate; reconcile divergent maps
  before producing more output.

If the map directory is a Git repository, ignore the sidecar files and never
commit while `ipmask` is running:

```gitignore
*.lock
*.tmp
```

## Streaming and partial output

`ipmask` reads newline-delimited records in batches (default 1,000 records or
1 MiB) and writes each batch after it commits. Lines longer than 16 MiB fail
with exit status 5. If a run fails, earlier batches are already on stdout; with
`> file` redirection that file is partially written. Write to a temporary file
and rename it on success if that matters. Because output is batched,
interactive use such as `tail -f | ipmask` shows output only when a batch
fills; use `--batch-records 1` for line-by-line output.

## Exit status

| Status | Meaning |
|---|---|
| 0 | success |
| 2 | usage error or invalid key |
| 3 | mapping, lock or map file error |
| 4 | input or output error, including a closed pipe |
| 5 | rejected content or exhausted synthetic pool |

## Jira

`examples/jira-mask.pl` shows the intended integration: decode issues as JSON,
pick each issue's collection key from a trusted map of Jira project IDs, walk
text fields and Atlassian Document Format text nodes (including link URLs),
mask one batch per key, put results back by index and print the sanitized
JSON. Addresses split across formatting nodes are reported by path for review.
The original issues are not modified, and no Jira credentials are needed.

```bash
perl examples/jira-mask.pl --map-dir "$HOME/private/ipmaps" \
    --key-map examples/key-map.json examples/sample-issues.json > masked.json
```

Never regex-rewrite serialized JSON, and never derive the key from ticket
text. In a real pipeline, checkpoint the Jira cursor only after the sanitized
destination accepts a batch.

## Benchmark

```bash
perl bench/bench.pl                     # 1,000,000 occurrences, two workloads
perl bench/bench.pl --high 500000 --mode subnet
```

The input is generated deterministically. Each workload runs in its own
process on a fresh map and reports distinct addresses, elapsed time,
occurrences per second, input MiB/s, peak RSS (VmHWM), final snapshot size
and commit count. Results depend on the machine; run it where you deploy.
Every changed batch rewrites the whole snapshot, so high-cardinality input
with small batches is dominated by snapshot writes; raise `--batch-records`
(or `batch_records`) for bulk loads.

## Layout

- `lib/Net/IP/Pseudonymizer.pm`: public API
- `lib/Net/IP/Pseudonymizer/{Address,Map,Store,Error}.pm`: detection, mapping
  state and JSON format, file storage and locking, exceptions
- `bin/ipmask`: command-line filter
- `examples/`: Jira example with sample data only
- `bench/`: reproducible benchmark
- `tools/suspicious-shapes.pl`: lists the shapes of suspicious candidates (digits as `9`, hex letters as `x`) with counts, to find formats worth an ignore pattern
- `t/`: test suite
