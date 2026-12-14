# Upgrading maxminddb

## 0.33 to 0.34

### Enum variants with data

If you write custom databases, store each variant and its payload in a
single-entry map. For example, the Serde representation of
`Message::Text("hello")` is `{"Text": "hello"}`. The key must be a UTF-8
string, either inline or behind one pointer.

A bare `"Text"` now fails to decode. In 0.33 the decoder could read the next
value in the enclosing array or map as the payload.

For a unit variant, use a string name or a zero-based index encoded as
uint16, uint32, or uint64. The decoder now rejects MMDB bytes and invalid
UTF-8 as names, even with `#[serde(other)]`. A catch-all unit variant can
still accept an unknown variant in map form and skip its payload.

### Database checks

If you generate databases, check these cases before distributing a new file.

- Give each language in the metadata `description` map a unique key.
  Opening the database now fails on duplicates.
- Use strings for all map keys. Opening a database checks the metadata
  keys it reads. It skips the values of unknown fields, including any
  maps they contain. `decode()` and `decode_path()` also check only the
  keys they read. Integer keys no longer decode into `BTreeMap<u16, T>`,
  and MMDB bytes no longer work as field names.
- Point directly to values. `Reader::verify()` checks for pointers to
  pointers and non-string keys, including in maps you skip.
- Check the extended type byte. The reader now rejects zero, which it
  previously treated as a map.
- Count the full nesting depth each time a record references a shared
  value. Verification enforces its 128-level limit even when it has
  already checked that value at a shallower depth.

If a search uses all address bits without reaching a leaf, `lookup()` now
returns `MaxMindDbError::InvalidDatabase`. Check for errors from `networks()`
and `within()` too. They report this error once and stop, so ignoring it
can leave you with an incomplete list of networks.

## 0.32 to 0.33

### Newtype deserialization

`deserialize_newtype_struct` now calls `Visitor::visit_newtype_struct`.
Before 0.33, it decoded the inner value and passed it straight to methods
such as `visit_str` or `visit_map`. Derived newtypes such as
`struct Name(String)` now work.

If you wrote a visitor for `deserialize_newtype_struct` by hand, implement
`visit_newtype_struct` and deserialize the inner value there.

```rust
fn visit_newtype_struct<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserializer.deserialize_str(self)
}
```

## 0.31 to 0.32

### Removal of the simdutf8 feature

The `simdutf8` feature is gone. It did not speed up lookups on production
GeoIP2 City and Country databases. Cargo rejects a dependency that still
enables it, so remove it from your feature list.

**Before (0.31)**

```toml
maxminddb = { version = "0.31", features = ["simdutf8"] }
```

**After (0.32)**

```toml
maxminddb = "0.32"
```

## 0.30 to 0.31

### Decoding limits

The decoder limits how much data it expands when reading a record or
metadata. It counts repeated uses of a shared value each time it decodes
that value.

- Up to 65,536 values per operation.
- Up to 2 MiB of strings and bytes. Struct field names and other schema
  identifiers have a separate allowance of 32 bytes each.

If the entire record is a string, you can decode it as `&str` or `String`
without the 2 MiB limit. The limit applies if you decode it as
`serde_json::Value` or reach it through a map or array, even with
`decode_path::<&str>()`.

`Reader::verify()` has its own work limit. Exceeding a work or expansion
limit returns `MaxMindDbError::ResourceLimit`. You cannot raise these limits.
Selecting fewer fields can help if their combined size exceeds the limit.
If one field alone exceeds it, split the data when you write the database.

The `geoip2::City` and `geoip2::Enterprise` types also reject records with
more than 32 subdivisions (`geoip2::MAX_SUBDIVISIONS`) with
`MaxMindDbError::Decoding`.

`MaxMindDbError` is `#[non_exhaustive]`, so existing `match` expressions
still compile. Add a `ResourceLimit` arm if you handle errors by variant.

## 0.28 to 0.29

### Reader metadata

`Reader::metadata` is now private. Use `Reader::metadata()` to access
validated metadata by shared reference.

**Before (0.28)**

```rust
let database_type = &reader.metadata.database_type;
```

**After (0.29)**

```rust
let database_type = &reader.metadata().database_type;
```

### Metadata build time

`Metadata::build_time()` now returns `Result<SystemTime, MaxMindDbError>`.
Databases whose `build_epoch` cannot be represented as `SystemTime` are
rejected as invalid when opened or verified.

**Before (0.28)**

```rust
let build_time = reader.metadata.build_time();
```

**After (0.29)**

```rust
let build_time = reader.metadata().build_time()?;
```

### Metadata validation

Opening a database now rejects unsupported major format versions, unsupported
IP versions, zero-node search trees, and unrepresentable build epochs as
invalid databases. Minor format versions are still accepted for forward
compatibility.

## 0.26 to 0.27

### Lookup API

`lookup()` now returns a `LookupResult`. Call `decode()` on it when you need
the record.

**Before (0.26)**

```rust
let city: Option<geoip2::City> = reader.lookup(ip)?;
if let Some(city) = city {
    println!("{:?}", city.city);
}
```

**After (0.27)**

```rust
let result = reader.lookup(ip)?;
if let Some(city) = result.decode::<geoip2::City>()? {
    println!("{:?}", city.city);
}
```

Use `result.has_data()` to check for a record without decoding it. To
read one field, use `result.decode_path()`.

### Replacing `lookup_prefix()`

Call `network()` on the result to get the prefix length.

**Before (0.26)**

```rust
let (city, prefix_len) = reader.lookup_prefix::<geoip2::City>(ip)?;
```

**After (0.27)**

```rust
let result = reader.lookup(ip)?;
let city = result.decode::<geoip2::City>()?;
let prefix_len = usize::from(result.network()?.prefix());
```

### Network iteration

The `within()` method now requires a `WithinOptions` parameter.

**Before (0.26)**

```rust
for item in reader.within::<geoip2::City>(cidr)? {
    let item = item?;
    println!("{}: {:?}", item.ip_net, item.info);
}
```

**After (0.27)**

```rust
for result in reader.within(cidr, Default::default())? {
    let result = result?;
    let network = result.network()?;
    if let Some(city) = result.decode::<geoip2::City>()? {
        println!("{}: {:?}", network, city);
    }
}
```

To change which networks the iterator returns, pass a `WithinOptions` value.

```rust
use maxminddb::WithinOptions;

let options = WithinOptions::default()
    .include_aliased_networks()      // Include IPv4 via IPv6 aliases
    .include_networks_without_data() // Include networks without data
    .skip_empty_values();            // Skip empty maps/arrays

for result in reader.within(cidr, options)? {
    // ...
}
```

### GeoIP2 name fields

The `names` fields now use a `Names` struct instead of `BTreeMap`.

**Before (0.26)**

```rust
let name = city.city
    .as_ref()
    .and_then(|c| c.names.as_ref())
    .and_then(|n| n.get("en"));
```

**After (0.27)**

```rust
let name = city.city.names.english;
```

The `Names` struct has these fields.

- `german`
- `english`
- `spanish`
- `french`
- `japanese`
- `brazilian_portuguese`
- `russian`
- `simplified_chinese`

### Nested GeoIP2 structs

If a nested record is missing, its field now holds the default value for
that struct. Missing subdivisions give you an empty vector.

**Before (0.26)**

```rust
let iso_code = city.country
    .as_ref()
    .and_then(|c| c.iso_code.as_ref());

let subdivisions = city.subdivisions
    .as_ref()
    .map(|v| v.iter())
    .into_iter()
    .flatten();
```

**After (0.27)**

```rust
let iso_code = city.country.iso_code;

for subdivision in &city.subdivisions {
    // ...
}
```

Leaf values (strings, numbers, bools) remain `Option<T>`.

### Removed trait fields

The `is_anonymous_proxy` and `is_satellite_provider` fields have been removed
from `country::Traits` and `enterprise::Traits`. These fields are no longer
present in MaxMind databases.

For anonymity detection, use the [Anonymous IP database](https://www.maxmind.com/en/geoip2-anonymous-ip-database).

### Error types

Error variants now use structured fields.

**Before (0.26)**

```rust
match error {
    MaxMindDbError::InvalidDatabase(msg) => {
        println!("Invalid database: {}", msg);
    }
    // ...
}
```

**After (0.27)**

```rust
match error {
    MaxMindDbError::InvalidDatabase { message, offset } => {
        println!("Invalid database: {} at {:?}", message, offset);
    }
    MaxMindDbError::InvalidInput { message } => {
        println!("Invalid input: {}", message);
    }
    // ...
}
```

The reader returns `InvalidInput` if you look up an IPv6 address in an
IPv4-only database.

### Migration checklist

1. Update `lookup()` calls to use `.decode::<T>()?`
2. Replace `lookup_prefix()` with `lookup()` + `network()`
3. Add `Default::default()` as second argument to `within()`
4. Update `within()` loops to use `result.network()` and `result.decode()`
5. Replace `names.get("en")` with `names.english`
6. Remove `.as_ref()` chains for nested GeoIP2 fields
7. Remove references to `is_anonymous_proxy` and `is_satellite_provider`
8. Update error matching to use struct patterns
