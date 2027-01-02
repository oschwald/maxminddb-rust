# Contributing

Fork the repository and open a pull request with your change.

## Tests

The tests and examples use databases from a Git submodule. From the
repository root, run the following commands.

```sh
git submodule update --init
cargo test
cargo test --all-features
```

To check the API docs locally, run `cargo doc --no-deps --features mmap --open`.
The `mmap` feature includes the memory-mapped reader in the docs.

## Development tools

[mise](https://mise.jdx.dev) installs the versions of Rust, Precious,
Prettier, Node.js, Python, and cargo-fuzz in `mise.lock`. Run `mise install --locked`
in the repository. The linters also use rustfmt and Clippy from that Rust
toolchain. The MSRV checker and release script require Python 3.11 or
newer. If using mise, activate it before running these scripts.

Run `mise exec -- precious lint --all` to check the whole repository.
To check staged files before each commit, activate mise in your shell
and run `git config core.hooksPath .githooks`.

If you update the tools, commit `mise.lock` and the files under
`.mise/locks/` together. The lockfile identifies the npm lockfile by
its digest.

See the [fuzzing guide](fuzz/README.md) for the decoder and reader targets.

## Examples

You can run the [examples](examples/) with the included City test database.

```bash
cargo run --example lookup -- test-data/test-data/GeoIP2-City-Test.mmdb 89.160.20.128
cargo run --example within -- test-data/test-data/GeoIP2-City-Test.mmdb 89.160.20.0/24
```

## Benchmarks

Put a [GeoLite2 City database](https://dev.maxmind.com/geoip/geoip2/geolite2/)
in the repository root as `GeoLite2-City.mmdb`. Run `cargo bench` for the
full suite or choose a [Criterion](https://github.com/bheisler/criterion.rs)
benchmark to measure lookups or decoding.

```bash
cargo bench --bench lookup
cargo bench --bench serde_usage
```

The `serde_usage` suite covers typed records, ignored fields, JSON, borrowed
string bytes, and individual fields. Criterion writes its HTML report to
`target/criterion/report/index.html`.

To measure the tree walk, decoding, and opening a reader separately, pass
a City or Country database to `lookup_workloads`.

```bash
cargo bench --bench lookup_workloads -- /path/to/GeoLite2-City.mmdb
```

The JSON output includes hit counts, five samples per measurement, and
their median. The benchmark uses repeatable random addresses and a separate
sample of matching networks. Each network has the same chance of selection,
regardless of its size. Both database types decode into `geoip2::City`.

For comparisons, use the same database, compiler, build flags, and CPU
affinity. `open_buffer` includes building the prefix index and excludes disk
reads. The lookup measurements start after warmup.

- `MMDB_BENCH_MS` sets the minimum duration of each sample in milliseconds.
  The default is 200.
- `MMDB_BENCH_FILTER` selects names containing a substring such as `tree/`
  or `open_buffer`.
