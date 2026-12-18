# Rust MaxMind DB Reader

[![crates.io](https://img.shields.io/crates/v/maxminddb.svg)](https://crates.io/crates/maxminddb) [![Released API docs](https://docs.rs/maxminddb/badge.svg)](https://docs.rs/maxminddb)

Look up IP addresses in GeoIP2, GeoLite2, and other MaxMind DB files.
You can decode a record into a [built-in GeoIP2 type](https://docs.rs/maxminddb/latest/maxminddb/geoip2/),
use your own Serde type, or read a single field.

[API documentation](https://docs.rs/maxminddb) · [Upgrading](UPGRADING.md) ·
[Changelog](CHANGELOG.md)

## Look up an IP address

Add `maxminddb` to your `Cargo.toml`. The minimum supported Rust version is 1.77.

```toml
[dependencies]
maxminddb = "0.34"
```

Open the database once and reuse the reader for each lookup. This example
uses a [GeoLite2 City database](https://dev.maxmind.com/geoip/geoip2/geolite2/).
Replace the path with the location of your file.

```rust
use maxminddb::{geoip2, path, Reader};
use std::net::IpAddr;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let reader = Reader::open_readfile("/path/to/GeoLite2-City.mmdb")?;

    let ip: IpAddr = "89.160.20.128".parse()?;
    let result = reader.lookup(ip)?;
    println!("Network: {}", result.network()?);

    if let Some(city) = result.decode::<geoip2::City>()? {
        println!("Country: {}", city.country.iso_code.unwrap_or("N/A"));
        println!("City: {}", city.city.names.english.unwrap_or("N/A"));
    }

    let iso_code: Option<&str> = result.decode_path(&path!["country", "iso_code"])?;
    println!("Country code via decode_path: {}", iso_code.unwrap_or("N/A"));

    Ok(())
}
```

`lookup()` searches the tree without decoding the record. The example shows
two ways to read the same country code. If you only need that field, use
`decode_path()` on its own. The returned `&str` borrows from the database.

An address with no record is a normal result. `has_data()` returns `false`,
and both decode methods return `Ok(None)`. You can still call `network()`
to find the range that has no data. A missing field also gives `Ok(None)`
from `decode_path()`.

If many addresses share a record, you can cache the decoded value by
`offset()`. Keep the cache with the reader. A new database can use the
same offset for a different record.

## Iterate over networks

Use `networks()` for the whole database or `within()` for a CIDR range.
Both return whole networks. For example, if you request a `/32` inside a
`/25` record, you get the `/25`. An IPv6 database can return an IPv4 network
for an IPv6 query or vice versa. See
[`Reader::within()`](https://docs.rs/maxminddb/latest/maxminddb/struct.Reader.html#method.within)
for the IPv4 and IPv6 rules.

By default, iteration skips networks without a record. Use
`skip_empty_values()` to also skip records whose top-level value is an
empty map or array.

```rust
use maxminddb::{Reader, WithinOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let reader = Reader::open_readfile("/path/to/GeoLite2-City.mmdb")?;
    let cidr = "89.160.20.0/24".parse()?;
    let opts = WithinOptions::default().skip_empty_values();

    for result in reader.within(cidr, opts)? {
        let lookup = result?;
        println!("{}", lookup.network()?);
    }

    Ok(())
}
```

## Database files and features

- `Reader::open_readfile()` reads the file into memory.
- `Reader::from_source()` accepts bytes you already have, including a
  borrowed slice.
- `Reader::open_mmap()` maps the file into memory. Enable the `mmap`
  feature and make sure nothing modifies or truncates the file while
  the reader exists.

```toml
[dependencies]
maxminddb = { version = "0.34", features = ["mmap"] }
```

Opening a database checks its metadata and layout. To check the search tree
and the records it references, call `reader.verify()?` after opening the file.
This can take some time and memory on large databases.

### String validation

The `unsafe-str-decode` feature skips UTF-8 checks when decoding strings
from the data section. With this feature, decoding invalid UTF-8 from a
record into a Rust string can cause undefined behavior. Only enable it for
databases you trust.

The reader still checks the metadata strings it decodes, so opening a
database does not rely on that trust. `reader.verify()?` checks every string
in the metadata and in the records the tree references. You can call it
before the first lookup. Its result holds only while the database bytes
stay unchanged.

If you are writing a language binding, see
[`deserialize_any_with_raw_strings()`](https://docs.rs/maxminddb/latest/maxminddb/fn.deserialize_any_with_raw_strings.html).
It lets you validate strings as you convert them to the other language's
string type.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[ISC](LICENSE)
