# Net::IP::Pseudonymizer and ipmask

## Implementation brief

Build a Perl distribution for Linux with a reusable object-oriented module and a thin Unix filter. Target Perl 5.16.3 or newer. Use strict, warnings, Socket, Digest::SHA, Encode, Fcntl, File::Temp, IO::Handle and Test::More where practical. Declare dependencies in Makefile.PL, including a JSON codec capable of rejecting duplicate object keys. Test on the oldest supported Perl and a current Perl. Provide POD, a README, a working example for processing Jira fields, and automated tests. Keep all detection, allocation and persistence logic in the module.

The unit of identity is **one collection key plus one address family and packed address**. Every occurrence within that collection must receive the same substitute for a given mode across documents, processes and restarts. Two different addresses must never receive the same substitute within that scope. Different keys are independent and may reuse labels. Carry the collection key separately when aggregating results.

## Public API

~~~perl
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
my $orig  = $mask->unmask_string($clean);
my $list  = $mask->unmask_batch($batch);
my $count = $mask->unmask_stream(\*STDIN, \*STDOUT);
$mask->close;
~~~

- Require an existing trusted directory and a nonempty, case-sensitive Unicode key. Reject control characters, surrounding whitespace and invalid Unicode. Preserve internal spaces. Never derive the key from ticket text. Prefer stable client or project IDs over display names. Never fall back to a global collection.
- Bind each instance to one immutable key and mode. Default to `token` for capacity and minimal topology disclosure. Multiple modes share one JSON file. Reopening in another mode must leave all earlier assignments intact.
- `mask_ip` accepts exactly one bare valid IP. Reject decorated or malformed values. `lookup` never allocates and returns undef when unassigned in this mode. Preserved addresses return themselves. `reverse_lookup` accepts an exact substitute and returns the canonical original or undef for unknown values. Restrict reverse lookup to trusted callers.
- `mask_string` returns a new scalar. `mask_batch` accepts an array reference of defined strings, returns a new array reference in input order and commits once for the whole batch. Empty strings are valid. Do not modify caller data. Retain the input's byte or character semantics.
- `mask_stream` accepts caller-owned handles, checks read and write errors and leaves handles open. Return per-call counts for records, matches, preserved occurrences, replacements, new addresses, new synthetic assignments and commits. Expose cumulative counts through `stats`. Never include raw text or IPs in statistics.
- `unmask_string`, `unmask_batch` and `unmask_stream` recreate the original text from text masked with the same key, mode and policy. Replace every substitute of the instance's mode with its canonical original and leave all other text byte for byte. Never allocate or write the map. Leave unknown substitutes and other modes' labels unchanged and count them. Return `records`, `restored` and `unknown` counts from the stream method and as a second value in list context from the others. Reload once before reporting a substitute as unknown. Recognition relies on the reservation rules: raw input never contains the mode's labels or synthetic-pool addresses. The map stores no spellings. Restore IPv6 in the form chosen by the constructor option `ipv6_format`: `compressed` (default, canonical), `full` (eight groups without leading zeros, as Oracle Clusterware writes them) or `padded` (eight four-digit groups). IPv4 always restores exactly. Restrict unmasking to trusted callers like reverse lookup.
- `close` releases resources, is idempotent and prevents further use. No deferred writes in DESTROY. Exceptions must have stable error codes and safe messages without original addresses or ticket contents.

## Mapping rules

Fresh collection, input order as shown, default prefixes. The three output columns illustrate separate passes over the originals.

| Input | token | subnet | synthetic |
|---|---|---|---|
| 10.23.33.124:1521 | IP4-000001:1521 | NET4-001-IP001:1521 | 192.0.2.1:1521 |
| 10.23.33.125/27 | IP4-000002/27 | NET4-001-IP002/27 | 192.0.2.2/27 |
| 10.45.67.124 | IP4-000003 | NET4-002-IP001 | 192.0.2.3 |
| [fd00::a]:443 | [IP6-000001]:443 | [NET6-001-IP001]:443 | [2001:db8::1]:443 |
| 10.23.33.124 | IP4-000001 | NET4-001-IP001 | 192.0.2.1 |

1. Validate and canonicalize before lookup. Check preservation before allocation. Use family-tagged packed bytes as internal hash keys. Keep forward, reverse, group and occupied-output indexes in memory. Never scan the JSON file per match.
2. On first sight in any mode assign an increasing family-local ID, a family-local network ID and a host ID local to that network. Start at 1, allocate in encounter order and never recycle. Padding widths are minima. Fail before integer overflow. Derive token and subnet labels from these immutable IDs.
3. Compute the group by masking packed bytes with the configured prefix, including non-byte boundaries. Allow 0..32 and 0..128. Defaults /24 and /64 are grouping assumptions. A CIDR suffix in text never changes the grouping or the identity. Two hosts sharing a group may belong to different operational subnets.
4. Allocate synthetic values lazily on first synthetic use. Preserve family. Walk `192.0.2.1–254`, `198.51.100.1–254` and `203.0.113.1–254` in order. For IPv6 increment the low 96 bits of `2001:db8::/32` starting at 1 using packed arithmetic. Skip preserved values and occupied outputs. Synthetic results preserve syntax only. They convey no routing, prefix alignment or network membership.
5. Fail with `POOL_EXHAUSTED` before releasing the affected batch if no candidate remains. Never wrap, silently switch modes or emit the original. The default IPv4 limit is 762 distinct synthetic assignments per key before exclusions. Token and subnet modes remain usable independently.

### Collision boundary

Reserve the synthetic candidate ranges for output in synthetic mode. Reject non-preserved raw input in those ranges with `RESERVED_INPUT`, including the first occurrence and any later batch. A preserved address inside a pool must be permanently excluded from allocation. On enabling synthetic mode check prior originals for overlap. Once a synthetic assignment exists, enforce this reservation on new originals in every mode for that key. Use token or subnet alone for corpora containing documentation IPs.

Reject literal generated-label patterns in raw input for the corresponding label mode with `RESERVED_LABEL`. Scan original spans once, never rescan inserted text. Treat all calls as raw-input operations. Do not infer that a ticket has already been sanitized from its contents. Store processing status separately. Cross-key uniqueness and arbitrary reprocessing of masked data are outside the guarantee.

## Address recognition and preservation

Use a bounded candidate scanner followed by `Socket::inet_pton` validation. No DNS or network calls. Use four decimal IPv4 octets 0..255 without ambiguous leading zeroes. Accept IPv6 compressed, expanded, mixed case and embedded dotted tails. Try the complete IPv6 candidate before IPv4. Use lowercase canonical IPv6 with longest zero run compressed, first run on ties, no single zero compression and hexadecimal tails for storage. IPv4-mapped IPv6 has its own IPv6 identity. Equivalent spellings must match by packed value.

Keep one editable module list, exposed through `default_preserve` returning a copy. Supply constructor options `preserve_add` and `preserve_remove` as array references. Validate and normalize them, reject contradictory changes and compare by exact address. Include the mapped IPv6 forms of preserved IPv4 addresses automatically. Preserve the exact input spelling and allocate no IDs for exceptions.

~~~perl
our @DEFAULT_PRESERVE = qw(
    0.0.0.0 127.0.0.1 :: ::1
    1.1.1.1 1.0.0.1
    2606:4700:4700::1111 2606:4700:4700::1001
    8.8.8.8 8.8.4.4
    2001:4860:4860::8888 2001:4860:4860::8844
);
~~~

Do not exempt whole private, loopback, link-local or public ranges. The resolver entries are a configurable disclosure decision.

- Replace only the address span. Preserve brackets, port digits, CIDR suffixes, zone IDs, whitespace, punctuation, CRLF and missing final newlines. Zone IDs are outside identity and may reveal interface names.
- Support Oracle `(HOST=10.1.2.3)`, URLs, `10.1.2.3:01521`, `[fe80::1%eth0]:443`, `fd00::1/64` and sentence-final periods. Interpret valid bare IPv6 as a complete address. Require brackets to identify an IPv6 port. Preserve suffix text even if a port or prefix is out of range.
- Avoid matching substrings of longer dotted numbers, identifiers, malformed IPv6 or MAC addresses. Leave malformed candidates intact and count suspicious cases. Offer `strict => 1` to reject suspicious malformed candidates before output. Document the detection heuristic. A valid four-component software version such as `19.0.0.1` is inherently ambiguous and is masked by default. Skip known version fields in the caller or with ignore patterns.
- Offer constructor options `ignore` (array reference of patterns, strings or `qr//`) and `ignore_file` (path or array reference of paths; one pattern per line, blank lines and `#` comments skipped). Reject invalid patterns with `BAD_ARGUMENT`. Leave an address wholly inside a match unmasked and count it as `ignored`; do not count a malformed candidate wholly inside a match as suspicious. Still mask a candidate that only partly overlaps a match. Keep ignored text subject to `RESERVED_LABEL` and `RESERVED_INPUT` so unmasking stays exact. Patterns are a disclosure decision and are not part of the stored policy.
- This is pseudonymization of literal IPs. Encoded strings, hostnames, credentials, email addresses and other identifiers need separate handling. Never promise complete anonymization.

## Persistent store and transaction protocol

Name files `<sha256-hex-of-UTF8-key>.json` and `<same-stem>.lock` under `map_dir`. Never use the raw key as a path. Verify the stored key on every load. An existing file with a different key is fatal. Hashing the filename does not conceal the JSON contents.

Example after assigning one IPv4 address in synthetic mode. The preservation array is deliberately shortened for this custom-policy example.

~~~json
{
  "schema": 1,
  "key": "customer-42/project-7",
  "revision": 1,
  "policy": {
    "prefix4": 24,
    "prefix6": 64,
    "preserve": ["0.0.0.0", "127.0.0.1", "::", "::1"],
    "mapped_preserve": true,
    "pool_version": 1,
    "label_version": 1
  },
  "groups": {
    "10.23.33.0/24": 1
  },
  "addresses": {
    "10.23.33.124": {
      "id": 1,
      "group": 1,
      "host": 1,
      "synthetic": "192.0.2.1"
    }
  }
}
~~~

Missing `synthetic` means unassigned. Persist the full sorted base preservation set after overrides. Rebuild indexes and next IDs from validated entries on load. Reject malformed JSON, duplicate keys, unknown schema, wrong types, invalid or duplicate IDs in scope, inconsistent groups, noncanonical keys, invalid synthetic assignments and policy mismatches. Never silently repair, truncate or reset. Policy changes require explicit migration or a new key. Freeze existing assignments.

1. Use a stable sidecar lock with exclusive `flock` for each transaction, including initialization. Different collections may proceed concurrently. Use a configurable timeout, default 30 seconds. Keep the lock file in place across renames. Refuse symlink targets and nonregular files. Require a trusted local directory. Create files with mode 0600.
2. Under lock, load or create an empty map on first open. Offer `require_existing` to prevent accidental creation on later runs. Treat disappearance after successful open as an error. Retain hot indexes across batches. Check file identity under lock against a held descriptor for the current snapshot. Reload after another writer replaces the file. Forbid in-place edits and repository operations while active.
3. Stage additions in small overlay hashes. Resolve repeated addresses against both staged and committed entries. On failure discard staged state. Skip rewriting unchanged maps.
4. For changes increment revision once, serialize deterministic UTF-8 JSON with sorted keys, indentation and final newline. Write a unique temp file in the same directory, check writes, flush, sync, close, atomically rename and sync the directory. On pre-rename errors leave the prior file intact. After uncertain commit invalidate cache, report failure and reload before retry. Clean up only owned temporary files.
5. Publish the updated cache and release the lock before returning results or writing to downstream handles. Never emit a new alias before durable commit. A failed downstream write may leave unused committed mappings. Rerunning the raw input must reuse them. Do not hold locks while waiting for stream input, Jira or downstream consumers.

Treat the JSON and Git history as sensitive. Ignore sidecar locks and temporary files in Git. Never automatically commit, push or merge. Use one authoritative working tree. Independent clones cannot coordinate allocations via local locks. Reconcile divergent maps before publishing more output. Provide a read-only `--check-map` validation command.

## Streaming and Jira integration

Read fixed-size chunks and assemble newline-delimited records. Default batch limits are 1,000 records or 1 MiB, whichever comes first. Allow an oversized single record up to a configurable 16 MiB hard limit, then fail with `RECORD_TOO_LARGE`. Preserve incomplete records across chunks. Process the last unterminated record. Use raw handles for the CLI. Count bytes consistently for decoded text using UTF-8 length. Previously committed batches may already be visible on failure.

For Jira, decode structured data first. Walk selected text fields and rich-text nodes, retaining their paths. Group by trusted collection key, batch strings, and put results back by index. Include URL attributes when appropriate. Flag addresses split across formatting nodes for caller-side reconstruction or review. Never regex-rewrite serialized JSON. Keep original tickets unchanged. This distribution needs no Jira credentials or HTTP client.

~~~perl
# One batch of decoded fields for a single trusted project.
my @fields = map { $_->{text} } @nodes;
my $masked = $mask->mask_batch(\@fields);
for my $i (0 .. $#nodes) {
    $nodes[$i]{text} = $masked->[$i];
}
~~~

Reuse instances per active key with a bounded cache. Close evicted instances. Construct new objects after fork. Checkpoint the Jira cursor only after the sanitized destination accepts the batch. Use ticket ID and revision for retry deduplication. A mapping commit and downstream delivery are separate operations.

Target average O(1) hash lookup and O(input size) scanning. Memory scales with active mappings plus buffered data and serialization overhead. Each changed JSON snapshot rewrites the entire collection. Benchmark repeated and high-cardinality workloads separately. If snapshot writes dominate, keep storage behind an interface so a transactional backend can later export the same JSON format.

## CLI contract

~~~bash
ipmask --map-dir "$HOME/private/ipmaps" --key ACME --mode token < tickets.txt > masked.txt
ipmask --map-dir "$HOME/private/ipmaps" --key ACME --mode subnet --prefix4 24 --prefix6 64 alert.log
ipmask --map-dir "$HOME/private/ipmaps" --key ACME --mode synthetic --stats listener.log
ipmask --map-dir "$HOME/private/ipmaps" --key ACME --check-map
ipmask --map-dir "$HOME/private/ipmaps" --key ACME --mode subnet --unmask masked.txt > restored.txt
~~~

Accept zero or more input paths in order, with `-` for stdin. Write only transformed bytes to stdout. Send errors and optional aggregate statistics to stderr. Support `--help`, `--version`, `--strict`, `--require-existing`, repeatable `--preserve-add` and `--preserve-remove`, `--batch-records`, `--batch-bytes`, `--max-record-bytes` and `--lock-timeout`. Support `--unmask` to recreate original text; it requires an existing map, cannot be combined with `--check-map`, and warns on stderr with a count when substitutes are unknown. Support `--ipv6-format compressed|full|padded` with `--unmask` only. Support repeatable `--ignore REGEX` and `--ignore-file FILE` when masking only. No in-place editing. Exit 0 on success, 2 for usage, 3 for mapping or lock errors, 4 for input/output errors and 5 for rejected content or exhausted pools. Stop at first failure. Document that shell redirection can leave partial output.

## Acceptance tests and delivery

Run `perl Makefile.PL`, `make` and `make test`. Include the following in the automated suite.

1. Reproduce the example table, alternate modes, restart and reverse every assignment. Check independent keys, Unicode, slashes, path traversal strings and missing directories.
2. Verify all default exceptions, expanded IPv6 equivalents, mapped exceptions, overrides and near misses. Verify exact preservation of punctuation, ports, CIDRs, zones and Unicode text.
3. Exercise /0, /32, /128, non-byte prefixes, repeated addresses, invalid octets, five-component Oracle versions, MACs, timestamps and mixed IPv6 tails. Compare string and stream output from identical initial maps at every chunk split in a small fixture.
4. Allocate 762 synthetic IPv4 addresses, reject 763 without output for that batch, then reuse an existing assignment. Check reserved inputs, label literals, preserved pool exclusions and padding overflow beyond 999 hosts.
5. Fork competing writers against one key with shared and disjoint addresses. Assert no lost entries or duplicate aliases. Test stale cache reload, lock timeout, concurrent unrelated keys and interrupted writers before and after rename.
6. Inject invalid JSON, duplicate keys, mismatched policies, symlinks, permission errors, disk write failures, broken pipes and oversized records. Verify safe diagnostics, map integrity and successful retries.
7. Confirm no revision change on a read-only repeat pass and at most one snapshot write per changed batch after initialization. Supply a reproducible benchmark with one million occurrences, reporting distinct count, throughput, peak RSS, snapshot bytes and commit count. Do not claim unmeasured results.
8. Recreate original text from masked output in every mode through string, batch, stream and CLI, preserving ports, brackets, CIDRs, zones, preserved addresses, CRLF and missing final newlines. Verify canonical restoration of noncanonical spellings by default, each `ipv6_format`, exact recreation of a source written in full form throughout, unknown and foreign substitutes left intact and counted, preserved pool addresses not counted, reload of substitutes assigned by another process, a wrong key restoring nothing, and no map change or allocation.
9. Verify ignore patterns: version strings left untouched and not suspicious under `--strict`, addresses outside matches still masked, partial overlaps masked, `ignored` counts, pattern files with comments, blank lines and CRLF, invalid patterns and missing files rejected, and reserved labels and pool addresses inside ignored text still rejected.

Deliver `lib/Net/IP/Pseudonymizer.pm`, supporting modules as needed, `bin/ipmask`, `Makefile.PL`, `t/`, `examples/`, `bench/` and `README.md`. Include sample data only. Exclude real mappings from the distribution.

## References

- [Perl Socket address conversion](https://perldoc.perl.org/Socket) and [flock](https://perldoc.perl.org/functions/flock)
- [IPv6 text representation, RFC 5952](https://www.rfc-editor.org/rfc/rfc5952.html)
- [IPv4 documentation blocks, RFC 5737](https://www.rfc-editor.org/rfc/rfc5737.html) and [IPv6 documentation prefix, RFC 3849](https://www.rfc-editor.org/rfc/rfc3849.html)
- [Cloudflare resolver addresses](https://developers.cloudflare.com/1.1.1.1/ip-addresses/) and [Google Public DNS addresses](https://developers.google.com/speed/public-dns/docs/using)
- [Linux rename](https://man7.org/linux/man-pages/man2/rename.2.html) and [fsync](https://man7.org/linux/man-pages/man2/fsync.2.html)

