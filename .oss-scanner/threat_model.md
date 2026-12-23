# Threat model

## What this project does and where untrusted input enters

This Rust library reads MaxMind DB (`.mmdb`) files, a binary format that maps
IP networks to records. Services use it to look up the addresses of their
clients. Bindings for other languages also use it.

There are two untrusted inputs:

- **The database.** Many applications use databases from a vendor that they
  trust, but some let their users upload one. Assume that an attacker controls
  every byte of the file or buffer.
- **The IP address.** Remote clients often choose the address or range passed
  to `lookup()` and `within()`.

The application is trusted. This includes its Serde types and visitors, its
`decode_path()` arguments, and its options.

## What the library must guarantee

For any database, with default features or `mmap`, and with or without a call
to `verify()`:

- Safe functions never cause undefined behavior. This includes a source for
  `from_source()` that returns different bytes on each call.
- Opening, `verify()`, `lookup()`, `decode()`, `decode_path()`, `networks()`,
  and `within()` do not panic, overflow the stack, or abort. Each returns an
  error for the bad data that it finds. Only `verify()` checks the whole
  database, so the others can succeed when they skip bad data.
- `decode()` and `decode_path()` stay within the limits in the documentation of
  `LookupResult::decode()`. `networks()` and `within()` stay within the visit
  limit in the documentation of `Within`.
- The time and memory for opening and `verify()` have a reasonable bound for
  the size of the file.

A way around one of the documented limits is a vulnerability.

### The `unsafe-str-decode` feature

This feature skips the UTF-8 check for strings in the data section. The
documentation recommends it only for trusted databases. However, some
applications enable it and call `verify()` on each database from a user before
the first lookup. With this feature, these must hold for any database:

- Opening and `verify()` do not cause undefined behavior.
- If `verify()` returns `Ok` and the bytes stay unchanged, lookups, iteration,
  and decoding do not cause undefined behavior. A string with invalid UTF-8
  that `verify()` accepts and `decode()` can reach is a vulnerability.

With this feature, undefined behavior is out of scope only when the caller
decodes invalid UTF-8 from a database that did not pass `verify()`.

## Components that matter most and least

Most important:

- `src/decoder.rs` and `src/decoder/`: the data section decoder. It has the
  `unsafe` code for unchecked slice access and unchecked UTF-8.
- `src/reader.rs`: metadata, search tree layout, the prefix index, lookups, and
  `verify()`.
- `src/within.rs`: network iteration and its visit limit.
- Offset and size arithmetic on 32-bit platforms, where `usize` has 32 bits.

Less important, but in scope: `src/geoip2.rs`, `src/metadata.rs`, and
`src/result.rs`.

Out of scope:

- The `fuzzing` feature. It is an internal entry point for the fuzz targets. A
  problem must also be reachable through the public API.
- `test-data/`, which is a submodule from another project, `dev-bin/`, tests,
  benchmarks, and examples.

## How to exercise it

The checkout is in `/src`. All dependencies are present, so these commands work
offline:

- `cargo test` runs the tests. `cargo test --all-features` includes `mmap` and
  `unsafe-str-decode`.
- `cargo test --features mmap --target i686-unknown-linux-gnu` runs them as a
  32-bit program.
- `cargo +nightly fuzz run reader -- -max_total_time=60 -max_len=32768` fuzzes
  whole databases with AddressSanitizer. The `decode` target fuzzes one value.
- `MIRIFLAGS=-Zmiri-disable-isolation cargo +nightly miri test --lib decoder::tests`
  checks the decoder for undefined behavior.
- `test-data/test-data/` has valid databases. `test-data/bad-data/` has corrupt
  ones.

A good reproducer is a Rust test that builds or patches a database and passes
it to `Reader::from_source()`. Use only the public API, and name the features
that it needs. Use a release build to show a stack overflow or a hang.

## How to rate severity

- **Critical:** code execution from a database or an IP address.
- **High:**
  - Undefined behavior that breaks a guarantee above, even without a
    demonstrated exploit.
  - A small database that makes opening, `verify()`, `lookup()`, `decode()`, or
    `decode_path()` run almost without end, exhaust memory, or stop the
    process. A stack overflow stops the process.
  - An IP address that causes a panic, a hang, or the record of another network
    with a valid database. Applications use lookups for access control.
- **Medium:**
  - A panic from a malicious database.
  - A database that passes `verify()` and then breaks a guarantee above, if the
    result is not already high.
- **Low:** a bypass of a limit that costs a small constant factor, or a problem
  that needs an unusual Serde type.

Rate a denial of service lower when the file must be large. Work in proportion
to the size of the file is not a vulnerability.

## What not to report

The documentation makes these the responsibility of the caller:

- Another process changes or truncates a file that `open_mmap()` mapped. The
  function is `unsafe` for this reason.
- A custom source returns a shorter slice after opening, and tree traversal
  panics. Undefined behavior in this case is still in scope.
- One call to `next()` on a crafted file of tens of megabytes blocks for a long
  time, within the visit limit.
- The total time to decode the records of all networks has no limit.
- A custom Serde visitor does not limit its own work or memory.
- A wide recursive Rust type needs a larger thread stack in a debug build.

These are also not vulnerabilities:

- A database contains false data. The library cannot know if a record is true.
- `verify()` rejects a database that lookups can read.
- An error message contains text from the database.
