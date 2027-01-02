# Change Log

## Unreleased

- Fix fresh builds on Rust 1.77 by removing the dependency on `thiserror`,
  whose latest release requires Rust 1.81.

## 0.35.0 - 2026-12-28

- The reader looks up IPv4 and IPv6 addresses faster via wider prefix tables
  (up to 6,480 bytes per reader) and tighter search-tree traversal.
- The decoder decodes strings and skipped values faster, including SSE2/SSSE3
  UTF-8 validation on `x86_64`.
- The decoder skips unused values with fewer hard-to-predict branches.
- Together, these changes make lookups faster. Random IPv4 lookups in a GeoIP2
  City database took less time than in 0.34.1, measured on one Intel CPU: 19%
  less for `geoip2::City`, 20% less for `geoip2::Country`, about 30%
  less for a struct with only the English city name, and 14% less for the
  country code with `decode_path()`.
- Added `Within::next_with_budget()`. It works like `next()`, but returns
  `WithinStep::Paused` after a given amount of work and keeps its position.
  Callers such as language bindings can use it to check for interrupts during
  a long iteration step.
- `networks()` and `within()` iterate faster. In a default release build on one
  Intel CPU, a pass over GeoLite2 City took 29% less time than in 0.34.1 when
  counting networks, about half the time when calling `network()` on each
  result, and 24% less time when decoding only the country code.

## 0.34.1 - 2026-12-22

- `networks()` and `within()` now limit how many search tree nodes they visit.
  A small corrupt database whose branches share nodes could previously keep
  them running without end. The limit is 128 times the node count, or
  1,048,576 nodes if that is larger. Iteration reports `ResourceLimit` once
  and stops. A valid database in which very many branches share nodes can also
  reach the limit. Counting the nodes makes iteration a few percent slower.
- `verify()` now stores the number of visits and the height of each search
  tree node, so it rarely reads a shared subtree again. It took 15 to 54% less
  time on the measured databases. The tree walk allocates 3 bytes of memory
  for each node.
- `verify()` now returns `ResourceLimit` if a walk of all paths in the search
  tree needs too many node visits. The limit is 128 times the node count, or
  1,048,576 visits if that is larger. A small corrupt database whose branches
  share nodes could previously keep it running without end.
- `verify()` no longer rejects valid databases that store identical search
  subtrees once. Previously, it returned `InvalidDatabase` if the tree held
  more than three times as many networks as nodes.
- `verify()` now rejects trees that fail only when you iterate them with
  `include_aliased_networks()`. It counts the nodes under each IPv4 alias
  and checks their depth.
- With `unsafe-str-decode`, opening a database with invalid UTF-8 in a
  metadata string that the reader decodes now returns `InvalidDatabase`.
  Previously, this was undefined behavior. Data-section strings still skip
  the check.

## 0.34.0 - 2026-12-13

If you write custom databases or implement Serde visitors, see the
[upgrade guide](https://github.com/oschwald/maxminddb-rust/blob/main/UPGRADING.md#033-to-034).

### Lookups and decoding

- `decode()` and `decode_path()` once again accept lossless numeric
  conversions, such as uint32 to `u64` and float to `f64`. These stopped
  working in 0.28.0. Metadata still requires the exact types in the spec.
- Enum variants with data now decode from a single-entry map. The key must
  be a UTF-8 string naming the variant. A name alone now returns an error.
  Previously, the decoder could take the next value as the payload.
  Unit variants accept UTF-8 string names and uint16, uint32, or uint64
  indices. They now reject byte strings and invalid UTF-8.
- You can now copy a `LookupResult` from any reader, including one that
  owns its data or maps a file. `Clone`, `Copy`, and `Debug` no longer
  require the data source to implement those traits.
- The reader looks up IPv4 addresses and decodes one-byte pointers faster.
- Decoding deeply nested records uses less stack space in debug builds.
  Wide recursive structs may still need a larger thread stack.

### Opening and verifying databases

- The reader now opens databases that omit the optional `languages` key.
  In that case, `Metadata::languages` is empty.
- The reader rejects duplicate language keys in the metadata
  `description` map. Previously, it kept the last description.
- Opening a database can now report an unsupported major version even
  when a new type appears before the version number in the top-level
  metadata map. For an unknown type inside a nested map or array, the
  reader still reports the type error.
- `Reader::verify()` now rejects pointers to pointers and non-string map
  keys in both metadata and data records. It also checks the full nesting
  depth each time it reaches a shared value, so the result no longer
  depends on which record it checks first.

### Corrupt databases and custom sources

- The decoder now requires a string for each map key it reads. Previously,
  Serde could read an integer key as a struct field index.
- The reader now rejects an extended type byte of zero. Previously, it
  read the value as a map.
- The decoder now restores its position after a failed pointer read.
  Previously, a Serde visitor could get an inflated count from
  `size_hint()`. With debug assertions or overflow checks enabled, the
  call could panic.
- If a search uses every address bit without reaching a leaf, `lookup()`
  now returns `InvalidDatabase` instead of reporting a miss. `networks()`
  and `within()` report the error once and stop. Previously, a cycle
  could cause the iterator to return the same error repeatedly.
- Fixed undefined behavior when a custom `AsRef<[u8]>` source returns a
  shorter slice after opening. If the slice no longer covers the data
  section, `decode()`, `decode_path()`, and iteration with
  `skip_empty_values()` now return `InvalidDatabase`. Tree traversal can
  still panic. This did not affect `Vec<u8>`, `&[u8]`, or `Mmap`.

### Documentation

- The API docs on docs.rs now include `Reader::open_mmap()` and mark
  items that require the `mmap` feature.

## 0.33.0 - 2026-11-12

- **Breaking:** `deserialize_newtype_struct` now calls the visitor's
  `visit_newtype_struct`. Before, it passed the inner value straight to
  methods such as `visit_str` or `visit_map`. Derived Serde newtypes around
  scalars, strings, and records now deserialize, including nested wrappers
  and pointer-backed values. A hand-written visitor that does not implement
  `visit_newtype_struct` now fails with an invalid type error. See
  `UPGRADING.md`.
- Declared a minimum supported Rust version (MSRV) of 1.77 in `Cargo.toml`.
  CI now builds the library with that version.
- Fixed `networks()` and `within()` dropping IPv6 networks that share a terminal
  data record or no-data sentinel with the IPv4 search start. IPv4 subtree
  aliases are still filtered by default.
- Fixed decoding of four-byte data pointers with control bytes 0x3D-0x3F.
  The decoder read their ignored low bits as an extended payload length and
  could return the wrong value or an error. Four-byte pointers with other
  control bytes decoded correctly.
- Added automatic prefix tables to speed up lookups, using 1,360 bytes per
  reader (8 IPv4 bits and 4 IPv6 bits). Building them adds a small one-time
  cost to opening a reader.
- Reduced decoder error-handling code on successful paths. Validation and
  error behavior are unchanged.
- Added a workload benchmark that separates tree traversal, record decoding,
  and reader construction, with hit counts and JSON timing results.

## 0.32.0 - 2026-09-12

- Reused precharged map-key bytes for raw identifier decoding, avoiding a
  second header parse while preserving payload limits and other Serde entry
  points. Added raw-string adapter and generic JSON decoding benchmarks.
- Breaking: Removed the `simdutf8` feature and its optional dependency. It did
  not improve lookup performance in benchmarks using production GeoIP2 City
  and Country databases. Remove `simdutf8` from dependency feature lists when
  upgrading.
- Improved record decoding performance by reducing internal error storage
  and streamlining pointer and payload decoding. Public error types and
  validation limits are unchanged.
- Fixed decoder cursor restoration when a typed pointer exceeds the nesting
  limit.
- Improved search-tree lookup performance for 24-bit and 28-bit databases
  by reading each child pointer from a single word within the node.
- Improved `decode_path()` performance by specializing map-key header
  decoding for inline strings and all pointer widths, including long keys.

## 0.31.0 - 2026-09-07

- Fixed a denial-of-service issue when decoding records or metadata. A
  crafted database could repeatedly reference shared data, causing excessive
  CPU and memory use. Decoding now limits the number of values and the amount
  of string and byte data expanded in a single operation. Operations that
  exceed these limits return `MaxMindDbError::ResourceLimit`.
- Limited subdivision lists in the built-in City and Enterprise types to 32
  entries to prevent excessive allocation from untrusted data.
- `Reader::verify()` now checks data referenced by unknown metadata fields.
- Limited the work performed by `Reader::verify()` to prevent excessive CPU
  use from databases with overlapping string payloads. Verification returns
  `MaxMindDbError::ResourceLimit` when this limit is exceeded.
- Improved record decoding performance by accelerating short ASCII string
  validation and inlining decoding entry points.

## 0.30.3 - 2026-08-23

- Fixed typed decoding of malformed overflowing extended types to consistently
  return an `InvalidDatabase` error.

## 0.30.2 - 2026-08-23

- No user-visible changes. This release republishes 0.30.1 because its
  immutable GitHub release was deleted.

## 0.30.1 - 2026-08-23

- Fixed malformed extended data types so decoding returns an
  `InvalidDatabase` error instead of panicking on `u8` overflow. GitHub #122.
- Added cargo-fuzz targets for standalone data values and public reader
  operations, including a bounded CI fuzzing job.

## 0.30.0 - 2026-07-18

- Added `deserialize_any_with_raw_strings()` for Serde-based format adapters
  to validate MMDB strings while constructing another runtime's native string
  type, avoiding duplicate UTF-8 validation without unsafe Rust. Adapters
  remain responsible for strict UTF-8 validation.
- Fixed network iteration on cyclic or over-deep corrupt search trees so it
  returns an error instead of looping indefinitely.
- Fixed `decode_path()` error rendering for extreme negative indexes and
  reduced path traversal header parsing.
- Removed decoder logging checks from hot deserialization paths.
- Fixed `verify()` to validate shared data-section pointer targets once, reject
  pointer cycles, invalid scalar encodings, and impossible container sizes.

## 0.29.0 - 2026-06-28

- Breaking: `Metadata::build_time()` now returns
  `Result<SystemTime, MaxMindDbError>` instead of panicking on
  unrepresentable timestamps, and databases whose `build_epoch` cannot be
  represented as `SystemTime` are rejected as invalid during open and verify.
- Breaking: `Reader::metadata` is now private. Use `Reader::metadata()` to
  access validated metadata by shared reference.
- Breaking: Opening a database now rejects unsupported major format versions,
  unsupported IP versions, and zero-node search trees. Minor format versions
  are still accepted for forward compatibility.
- Fixed: `within()` and `networks()` now handle IPv6 databases without an
  IPv4 subtree without reading terminal data nodes as tree nodes or
  panicking while formatting low IPv6 networks.
- Fixed: Skipping ignored or unknown fields now enforces data-section
  bounds and the maximum nesting depth instead of accepting truncated
  values or overflowing the stack on deeply nested corrupt data.
- Internal: Added focused benchmarks for network iteration and serde
  unknown-field skipping, plus metadata build-time conversion, to guard
  performance-sensitive fixes.
- Documentation: Fixed intra-doc links so docs build with warnings denied,
  and added a CI check to keep them passing.

## 0.28.1 - 2026-04-26

- Fixed: Databases with an impossible declared search tree size are now
  rejected during open/verify instead of causing runaway allocation
  during validation.
- Fixed: `within()` now rejects IPv6 CIDRs on IPv4-only databases instead
  of yielding unrelated networks.
- Fixed: Verification now rejects truncated scalar/string payloads instead
  of skipping past them and reporting the database as valid.
- Fixed: `LookupResult::network()` now uses the reader's measured IPv4
  subtree depth instead of assuming it always begins at bit 96.

## 0.28.0 - 2026-04-25

- Performance improvement: Faster search-tree traversal by dispatching
  on the database's record size to monomorphized node readers, replacing
  per-step branching on the record size.
- Performance improvement: Direct deserialization of scalars, sequences,
  maps, and structs through dedicated fast paths instead of routing
  through `deserialize_any`.
- Performance improvement: IPv4 and IPv6 lookups dispatch to dedicated
  paths, avoiding per-call address-kind checks on the hot path.
- Behavior change: Deserializing a database array into a tuple or
  tuple struct now returns a decoding error when the lengths do not
  match. Previously the mismatch was silently ignored.
- Fixed: A corrupt data pointer that would underflow during resolution
  now returns an `InvalidDatabase` error instead of panicking.

## 0.27.3 - 2026-02-16

- Removed the `release_max_level_info` feature from the `log` dependency, as
  libraries should not set a global release log-level cap. Pull request by
  monosans. GitHub #110.

## 0.27.2 - 2026-02-14

- Performance improvement: Faster lookups and record decoding in common paths,
  including control-byte header parsing and integer decoding.
- Performance improvement: Faster string decoding for ASCII-only values by
  using a dedicated ASCII fast path.
- Performance improvement: Reduced release-build overhead by compiling out
  debug/trace logging calls.
- Fixed: Truncated or corrupt data in control-byte headers now returns a
  decoding error instead of panicking.

## 0.27.1 - 2025-12-18

- Performance improvement: Skipped UTF-8 validation for map keys during
  deserialization. This significantly speeds up full record decoding by
  treating keys as raw bytes when matching against struct fields.
- Performance improvement: Optimized tree traversal by reducing bounds checks
  during node reading.

## 0.27.0 - 2025-11-28

This release includes significant API changes. See [UPGRADING.md](UPGRADING.md)
for migration guidance.

### Breaking Changes

#### Lookup API

- `lookup()` now returns `LookupResult` instead of `Option<T>`. The new API
  enables lazy decoding - data is only deserialized when explicitly requested.
- `lookup_prefix()` has been removed. Use `lookup(ip)?.network()` instead.

#### Iteration API

- `within()` now requires a second `WithinOptions` parameter. Use
  `Default::default()` for the previous behavior.
- `Within` iterator now yields `LookupResult` instead of `WithinItem<T>`.

#### GeoIP2 Structs

- The `names` fields now use a `Names` struct instead of `BTreeMap<&str, &str>`.
  Access names directly via language fields (e.g., `names.english`).
- Nested struct fields (`city`, `country`, `location`, etc.) are now
  non-optional with `Default`, simplifying access patterns.
- Removed `is_anonymous_proxy` and `is_satellite_provider` from `Traits`.
  These fields are no longer present in MaxMind databases.

#### Error Types

- `InvalidDatabase` and `Decoding` variants now use structured fields instead
  of a single string. Pattern matching must be updated.
- New `InvalidInput` variant for user input errors (e.g., IPv6 lookup in
  IPv4-only database).

#### Memory Mapping

- `Reader::open_mmap` is now `unsafe`. The caller must ensure the database
  file is not modified or truncated while the `Reader` exists. This fixes a
  soundness issue. Reported by paolobarbolini. GitHub #86.

### Added

- `LookupResult` type with lazy decoding support:
  - `has_data()` - Check if data exists for this IP
  - `network()` - Get the network containing the IP
  - `offset()` - Get data offset for caching/deduplication
  - `decode()` - Deserialize full record
  - `decode_path()` - Selectively decode specific fields by path
- `PathElement` enum and `path!` macro for navigating nested structures.
- `WithinOptions` to control network iteration behavior:
  - `include_aliased_networks()` - Include IPv4 via IPv6 aliases
  - `include_networks_without_data()` - Include networks without data records
  - `skip_empty_values()` - Skip empty maps/arrays
- `networks()` method for iterating over all networks in the database.
- `verify()` method for comprehensive database validation.
- `Metadata::build_time()` to convert `build_epoch` to `SystemTime`.
- `PartialEq` and `Eq` implementations for `Metadata` and `WithinOptions`.

### Changed

- Error messages now include byte offsets when available.
- `decode_path()` errors include path context showing where navigation failed.
- Added recursion depth limit (512) matching libmaxminddb and Go reader.
- Serde deserializer improvements: size hints, `is_human_readable()` returns
  false, `deserialize_ignored_any`, and `deserialize_enum` support.
- `MaxMindDbError` is now `#[non_exhaustive]`.

## 0.26.0 - 2025-03-28

- **BREAKING CHANGE:** The `lookup` and `lookup_prefix` methods now return
  `Ok(None)` or `Ok((None, prefix_len))` respectively when an IP address is
  valid but not found in the database (or has no associated data record),
  instead of returning an `Err(MaxMindDbError::AddressNotFoundError)`. Code
  previously matching on `AddressNotFoundError` must be updated to handle the
  `Ok(None)` / `Ok((None, prefix_len))` variants.
- **BREAKING CHANGE:** The `MaxMindDBError` enum has been renamed
  `MaxMindDbError` and variants have been renamed and refactored. For example,
  `IoError` is now `Io`, `InvalidDatabaseError` is now `InvalidDatabase`,
  `DecodingError` is now `Decoding`, `InvalidNetworkError` is now
  `InvalidNetwork`. The `MapError` variant has been replaced by `Mmap` (under
  the `mmap` feature flag). Code explicitly matching on the old variant names
  must be updated.
- **BREAKING CHANGE:** `MaxMindDbError` no longer implements `PartialEq`. This
  is because underlying error types like `std::io::Error` (now wrapped by the
  `Io` and `Mmap` variants) do not implement `PartialEq`. Code comparing errors
  directly using `==` or `assert_eq!` must be updated, typically by using
  `matches!` or by matching on the error kind and potentially its contents.
- Refactored `MaxMindDbError` handling using the `thiserror` crate. Variants
  like `Io`, `Mmap`, and `InvalidNetwork` now directly wrap the underlying
  error types (`std::io::Error`, `ipnetwork::IpNetworkError`).
- Errors wrapping underlying types (`Io`, `Mmap`, `InvalidNetwork`) now
  correctly implement `std::error::Error::source()`, allowing inspection of the
  original cause.
- The `Display` implementation for `MaxMindDbError` has been refined to
  generally show only the specific error details, often including the message
  from the source error, rather than prefixing with the variant name.
- `lookup_prefix` now returns the prefix length of the entry even when the
  value is not found.
- Fixed an internal bounds checking error when resolving data pointers. The
  previous logic could cause a panic on a corrupt database.

## 0.25.0 - 2025-02-16

- Serde will now skip serialization of the GeoIP2 struct fields when `Option`
  is none. Pull request by Stefan Sundin. GitHub #79.
- `Serialize` and `Clone` were added to the `Metadata` struct. Pull request by
  Stefan Sundin. GitHub #80.
- Added feature to use `simdutf8` as a faster alternative when
  `unsafe-str-decode` is too risky. Pull request by Jakub Onderka. GitHub #88.
- Minor internal refactoring and performance improvements.

## 0.24.0 - 2024-01-09

- Added the `is_anycast` field to the `Traits` struct. Pull request by Skye.
  GitHub #73.

## 0.23.0 - 2022-04-03

- Added `lookup_prefix` to return the prefix length for the network associated
  with the IP address. Pull request by Marek Vavruša. GitHub #26.

## 0.22.0 - 2022-03-23

- A `within` method has been added to the reader to allow iterating over all
  records in the database. Pull request by Ross McFarland. Github #50.
- Database structs in `maxminddb::geoip2` have been updated. Most noticeably,
  an `Enterprise` struct has been added and the `model` module has been
  replaced by `city` and `country` modules. Also, several missing fields have
  been added.
- `Mmap` is now re-exported for convenience. Pull request by zhuhaow. GitHub
  #54.
- Upgraded memmap2 dependency.

## 0.21.0 - 2021-07-20

- Reduce the amount of code generated by shrinking generic methods. Pull
  request by Markus Westerlind. GitHub #49.

## 0.20.0 - 2021-07-11

- Use `try_into` when decoding floating point values. Pull request by Sebastian
  Mayr. GitHub #47.

## 0.19.0 - 2021-06-25

- Switch from `memmap` to `memmap2`. Pull request by Gleb Pomykalov. GitHub
  #46.

## 0.18.0 - 2021-05-29

- The `memchr` crate is now used to improve the performance of finding the
  metadata start. Pull request by Markus Westerlind. GitHub #44.

## 0.17.3 - 2021-05-29

- Correct handling of pointers in the database metadata section. This bug
  caused the latest GeoIP2 ISP database from MaxMind to fail to load with an
  `InvalidDatabaseError` due to an invalid data type. Reported by
  Marwes-Imperva. GitHub #45.

## 0.17.2 - 2021-02-11

- Minor cleanup.

## 0.17.1 - 2021-01-03

- Restore compatibility with targets that don't support 128-bit integers. Pull
  request by Filip. GitHub #41.

## 0.17.0 - 2020-12-12

- Unsigned 128-bit integers are now decoded to a `u128` rather than a `[u8]`.
  Pull request by moschroe. GitHub #40.

## 0.16.0 - 2020-12-05

- This release includes major performance improvements and code cleanup. Pull
  request by Sebastian Mayr. GitHub #37.

## 0.15.0 - 2020-10-10

- Remove crate options leftover from before Rust 1.0. In particular, this crate
  no longer specifies `crate_type`. This should allow you to compile it with
  `panic = "abort"`. Reported by ye2020. GitHub #33.

## 0.14.0 - 2020-06-07

- BREAKING CHANGE: All Strings in the `geoip2` structs are not returned as
  references. This was done to provide a significant performance improvement
  when ownership is not needed. Pull request by Matthew Wynn. GitHub #31.
- A new opt-in feature, `unsafe-str-decode`, has been added that will skip
  UTF-8 validation when decoding strings. You should only use this when you
  trust that the MaxMind DB is valid and contains valid UTF-8 strings. This
  provides a modest performance improvement. Pull request by Matthew Wynn.
  GitHub #31.
- Many other internal improvements to reduce the number of allocations.

## 0.13.0 - 2019-01-21

- Missing models for `DensityIncome`, `Domain`, and `Asn` were added and the
  missing `is_in_european_union` field was added to the `Country` model. Pull
  request by Sebastian Nadorp. GitHub #19.
- More details are now included in the `Display` implementation for
  `MaxMindDBError`. Pull request by Mike Cooper. GitHub #20.

## 0.12.0 - 2018-12-09

- `Reader::open` has been removed. You should use `Reader::open_readfile` or
  `Reader::open_mmap`. Pull request by kpcyrd. GitHub #17 & #18.
- `Reader::open_readfile` no longer depends on `unsafe`. Pull request by
  kpcyrd. GitHub #17 & #18.

## 0.11.0 - 2018-11-12

- An optional `mmap` cfg feature flag has been added. When set, `open` will use
  the `memmap` crate to memory map the database file rather than reading it
  from file. In addition to `open`, `open_readfile` and `open_mmap` are
  available. PR by moschroe. GitHub #16.
- `Reader::open` now takes an `AsRef<Path>`. Also, #16.
- `Reader::from_buf` allows using an existing buffer instead of specifying a
  database file. PR by kpcyrd. GitHub #15.

## 0.10.0 - 2018-08-07

- Derive `Serialize` for GeoIP2 models. Pull request by Bryan Gilbert. GitHub
  #11.

## 0.9.0 - 2018-02-16

- Update logger to 0.4 and env_logger to 0.5.

## 0.8.1 - 2017-07-02

- Implement unimplemented deserialize methods.

## 0.8.0 - 2017-06-28

- API CHANGE: Switch to Serde for deserialization. Data structures being
  deserialized to must implement the `Deserialize` trait. Pull request by
  Wesley Moore. GitHub #5.

## 0.7.2 - 2017-04-16

- Update `log` to 0.3.7 and `rustc-serialize` to 0.3.23.

## 0.7.1 - 2016-11-13

- Update `rustc-serialize` to 0.3.21.

## 0.7.0 - 2016-05-15

- API CHANGE: `lookup` takes an `IpAddr` again instead of a `SocketAddr`. We
  previously switched to `SocketAddr` after `IpAddr` had been deprecated, but
  it has since been re-added.
