# Developer guide

Notes for working on Net::IP::Pseudonymizer and `ipmask`. User
documentation is in `README.md`, `perldoc Net::IP::Pseudonymizer` and
`ipmask --help`.

## Layout

| Path | Responsibility |
|---|---|
| `lib/Net/IP/Pseudonymizer.pm` | Public API, option validation, transaction flow, streaming, POD |
| `lib/Net/IP/Pseudonymizer/Address.pm` | Parsing, RFC 5952 canonical form, prefix grouping, synthetic pools, candidate scanner |
| `lib/Net/IP/Pseudonymizer/Map.pm` | In-memory indexes, staging overlay, JSON serializer, loader and validator |
| `lib/Net/IP/Pseudonymizer/Store.pm` | Directory and file checks, `flock`, snapshot identity, atomic durable writes |
| `lib/Net/IP/Pseudonymizer/Error.pm` | Exception class with stable codes |
| `bin/ipmask` | Thin CLI: options, error code to exit status mapping |
| `examples/` | Jira example with sample data only |
| `bench/bench.pl` | Reproducible benchmark |
| `tools/suspicious-shapes.pl` | Diagnostic: shapes of suspicious candidates, without values |
| `t/` | Test suite; `t/lib/TestUtil.pm` holds shared helpers |

Keep detection, allocation and persistence logic in the modules. The CLI and
examples should only parse arguments, call the API and report results.

## Building and testing

```bash
perl Makefile.PL
make
make test
make realclean          # remove build files afterwards
```

During development, run tests directly against `lib/`:

```bash
prove -l t/                    # whole suite
prove -lv t/03-store.t         # one file, verbose
prove -lw t/                   # with warnings enabled
podchecker lib/Net/IP/Pseudonymizer.pm lib/Net/IP/Pseudonymizer/*.pm bin/ipmask
```

| Test file | Covers |
|---|---|
| `01-address.t` | Parsing, canonical forms, prefixes, scanner cases |
| `02-modes.t` | Example table, modes, keys, preservation, text fidelity, labels, strict, stats |
| `03-store.t` | File format, corruption and policy rejection, file system hazards, reload, conflict, overflow |
| `04-synthetic.t` | Pool limits, reserved input, pool exclusions, prefix edges, padding |
| `05-stream.t` | `mask_stream`, batch limits, record limits, UTF-8 counting, every chunk split |
| `06-cli.t` | Options, exit statuses, `--check-map`, `--unmask`, `--ignore`, broken pipe |
| `07-example.t` | Jira example end to end |
| `08-concurrency.t` | Forked competing writers, lock timeout, unrelated keys, fork guard |
| `09-faults.t` | Injected write failures, killed writers, permissions, write counts, stream I/O errors |
| `10-unmask.t` | Restoring original text in every mode, unknown substitutes, read-only behavior |
| `11-ignore.t` | Ignore patterns and files, partial overlaps, reserved checks inside ignored text |
| `12-tools.t` | `tools/suspicious-shapes.pl` output and agreement with the module count |

Tests must not depend on the network, on root, or on files outside their own
temporary directories. Use `newdir()` from `TestUtil` for a private map
directory; it is removed at exit.

### Supported Perl versions

The minimum is Perl 5.16.3. Before releasing, run the suite on the oldest
Perl available as well as a current one, for example with perlbrew:

```bash
~/perl5/perlbrew/perls/perl-5.16.3/bin/perl Makefile.PL && make && make test
```

To stay compatible with 5.16, avoid:

- subroutine signatures and postfix dereference (`$ref->@*`);
- `keys`, `values`, `push` and similar on a bare reference (`keys $h`);
  always write `keys %$h`;
- non-core modules. Everything used must ship with Perl 5.16.3.

The `//` operator (5.10) and `s///r` (5.14) are safe to use.

### Test hooks

Two package variables exist only for tests. Never set them in production
code.

- `$Net::IP::Pseudonymizer::Store::FAULT`: a code reference called with a
  point name (`write`, `sync`, `rename`, `dirsync`) during a snapshot write.
  A `die` simulates a failure at that point; `POSIX::_exit` simulates the
  process being killed there. Always use `local` when setting it.
- `$Net::IP::Pseudonymizer::CHUNK_SIZE`: the `mask_stream` read size
  (default 65536). `05-stream.t` varies it to test every chunk split.

## Adding, removing or renaming files

The release tarball contains exactly the files listed in `MANIFEST`.
`MANIFEST.SKIP` lists patterns that are never included (build output, lock
and temp files, generated `.ppd` files and the internal spec
`ipmask-spec.md`, which is kept locally and is not tracked in Git).

After adding, removing or renaming any file:

```bash
perl Makefile.PL
make manifest           # adds new files that MANIFEST.SKIP does not exclude
make distcheck          # reports files missing from MANIFEST or from disk
```

- `make manifest` only adds entries. When a file is removed or renamed,
  delete its old line from `MANIFEST` by hand, then run `make distcheck`.
- Read the `Added to MANIFEST:` lines it prints. A file listed there that
  should not ship (scratch files, leftovers from an earlier build) needs a
  pattern in `MANIFEST.SKIP` and its line removed from `MANIFEST`.
- To keep a new file out of the tarball, add a regular expression for it to
  `MANIFEST.SKIP` before running `make manifest`.
- New test files go in `t/` with a `NN-name.t` name; `Makefile.PL` runs
  `t/*.t`. New modules go under `lib/` and need no `Makefile.PL` change
  unless they add a dependency (`PREREQ_PM`) or an executable (`EXE_FILES`).
- Commit `MANIFEST` together with the files it describes. `make manifest` leaves a
  `MANIFEST.bak` backup; it is ignored by Git and excluded from the tarball.

If a global Git ignore rule hides paths in this repository (for example a
pattern that matches the single-letter `t/` directory), add them with
`git add -f`. Check with `git check-ignore -v <path>`.

## Making a release

1. Update `$VERSION` in `lib/Net/IP/Pseudonymizer.pm`. `Makefile.PL` reads
   the distribution version from there. Keep the `$VERSION` lines in the
   other modules the same.
2. Make sure `MANIFEST` is current (see above).
3. Build and verify:

   ```bash
   perl Makefile.PL
   make distcheck
   make disttest          # unpacks the tarball contents and runs the suite there
   make dist              # writes Net-IP-Pseudonymizer-<version>.tar.gz
   make realclean
   ```

   `make disttest` catches files missing from `MANIFEST`: the tests run
   against the tarball contents, not the working tree.
4. Commit and tag the release, for example `git tag v0.02`.

Installing on a target host:

```bash
tar xzf Net-IP-Pseudonymizer-<version>.tar.gz
cd Net-IP-Pseudonymizer-<version>
perl Makefile.PL && make && make test && make install
```

## Invariants to preserve

These come from the specification and are easy to break by accident.

- **No output before commit.** New substitutes are returned or written only
  after the snapshot is durably committed and the lock released. No lock is
  held while waiting on input or writing output.
- **Assignments are immutable.** IDs, groups, hosts and synthetic values are
  never changed, reused or recycled. A reloaded map that lacks a committed
  assignment raises `MAP_CONFLICT`, and the instance must never write over
  it.
- **Never repair.** Invalid maps are rejected, never fixed, truncated or
  reset.
- **Safe diagnostics.** Error messages and statistics never contain original
  addresses or input text. Record indexes and counts are fine.
- **Raw input only.** Every call treats its input as raw; nothing infers that
  text was already masked.
- **No deferred writes.** Nothing is written from `DESTROY`.

## Map format stability

Loading requires the file to reserialize byte for byte through
`Map::serialize`. That check is what rejects duplicate JSON keys and manual
edits. As a consequence, any change to the serializer output (field order,
indentation, number or string formatting) makes every existing map fail to
load.

- Do not change `serialize` for an existing schema. A format change needs a
  new `schema` value, a loader that accepts the old one, and an explicit
  migration.
- Changes to labels or synthetic pools need `label_version` or
  `pool_version` bumps, since they change what existing maps mean.
- `03-store.t` compares a written map against a fixed expected text. If that
  test fails after a change, the format changed.

## Adding an error code

1. Throw it with `throw('CODE', 'safe message')` from
   `Net::IP::Pseudonymizer::Error`.
2. Add it to the ERRORS section of the POD in `lib/Net/IP/Pseudonymizer.pm`.
3. Map it in `%EXIT` in `bin/ipmask` if it should not exit with 3 (mapping,
   lock or state errors). Usage errors exit 2, stream I/O errors 4, rejected
   content and exhausted pools 5.
4. Add a test that triggers it.

## Benchmark

```bash
perl bench/bench.pl
perl bench/bench.pl --occurrences 2000000 --high 500000 --batch-records 5000
```

Results depend on the machine. Report measured numbers only, with the Perl
version and options used. Measure before and after any change made for
performance.
