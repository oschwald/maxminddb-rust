//! Lookup results and paths for reading individual fields.

use std::net::IpAddr;

use ipnetwork::IpNetwork;
use serde::Deserialize;

use crate::decoder::{TYPE_ARRAY, TYPE_MAP};
use crate::error::MaxMindDbError;
use crate::reader::Reader;

/// A network and an optional record from a lookup or network iterator.
///
/// The result borrows the [`Reader`]. A copy still refers to the
/// same record. You can call [`decode()`](Self::decode) and
/// [`decode_path()`](Self::decode_path) more than once on the same result.
/// Each call decodes the data it requests.
///
/// # Example
///
/// ```
/// use maxminddb::{path, Reader};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let reader = Reader::open_readfile("test-data/test-data/GeoIP2-City-Test.mmdb")?;
/// let result = reader.lookup("89.160.20.128".parse()?)?;
/// println!("Network: {}", result.network()?);
///
/// if result.has_data() {
///     let country: Option<&str> = result.decode_path(&path!["country", "iso_code"])?;
///     println!("Country: {}", country.unwrap_or("Unknown"));
/// }
/// # Ok(())
/// # }
/// ```
pub struct LookupResult<'a, S: AsRef<[u8]>> {
    reader: &'a Reader<S>,
    /// Offset into the data section, or None if not found.
    data_offset: Option<usize>,
    prefix_len: u8,
    ip: IpAddr,
    source: LookupSource,
    network_kind: NetworkKind,
}

// `Clone`, `Copy` and `Debug` are implemented by hand. Deriving them would
// require `S: Clone`, `S: Copy` and `S: Debug`, even though the struct only
// holds a shared reference to the reader. That made results from
// `Reader<Vec<u8>>` and `Reader<Mmap>` impossible to copy.
impl<S: AsRef<[u8]>> Clone for LookupResult<'_, S> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<S: AsRef<[u8]>> Copy for LookupResult<'_, S> {}

impl<S: AsRef<[u8]>> std::fmt::Debug for LookupResult<'_, S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LookupResult")
            .field("reader", &self.reader)
            .field("data_offset", &self.data_offset)
            .field("prefix_len", &self.prefix_len)
            .field("ip", &self.ip)
            .field("source", &self.source)
            .field("network_kind", &self.network_kind)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LookupSource {
    Lookup,
    Iter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkKind {
    V4,
    V6,
    V4InV6Subtree,
}

impl<'a, S: AsRef<[u8]>> LookupResult<'a, S> {
    #[inline]
    fn decoder(&self, offset: usize) -> Result<super::decoder::Decoder<'a>, MaxMindDbError> {
        Ok(super::decoder::Decoder::new(
            self.reader.data_section()?,
            offset,
        ))
    }

    /// Creates a new LookupResult for a found IP.
    pub(crate) fn new_found(
        reader: &'a Reader<S>,
        data_offset: usize,
        prefix_len: u8,
        ip: IpAddr,
        source: LookupSource,
        network_kind: NetworkKind,
    ) -> Self {
        LookupResult {
            reader,
            data_offset: Some(data_offset),
            prefix_len,
            ip,
            source,
            network_kind,
        }
    }

    /// Creates a new LookupResult for an IP not in the database.
    pub(crate) fn new_not_found(
        reader: &'a Reader<S>,
        prefix_len: u8,
        ip: IpAddr,
        source: LookupSource,
        network_kind: NetworkKind,
    ) -> Self {
        LookupResult {
            reader,
            data_offset: None,
            prefix_len,
            ip,
            source,
            network_kind,
        }
    }

    /// Returns `true` if the network has a record, even an empty map or array.
    ///
    /// This checks for a record without decoding it. Decoding can still fail.
    #[inline]
    pub fn has_data(&self) -> bool {
        self.data_offset.is_some()
    }

    /// Returns the matched network, even when the network has no record.
    ///
    /// For [`Reader::lookup()`], the network has the same address family as
    /// the query, including for IPv4-mapped IPv6 addresses. The exception
    /// is an IPv4 query in an IPv6 database that reaches a leaf before the
    /// IPv4 subtree begins. That network remains IPv6.
    ///
    /// For results from [`Reader::within()`] and [`Reader::networks()`],
    /// networks in the IPv4 subtree appear as IPv4 even if the requested
    /// range was IPv6.
    #[inline]
    pub fn network(&self) -> Result<IpNetwork, MaxMindDbError> {
        let (ip, prefix) = match (self.source, self.network_kind, self.ip) {
            (_, NetworkKind::V4, IpAddr::V4(v4)) => (IpAddr::V4(v4), self.prefix_len),
            (_, NetworkKind::V4InV6Subtree, IpAddr::V4(v4)) => (
                IpAddr::V4(v4),
                self.prefix_len - self.reader.ipv4_start_bit_depth as u8,
            ),
            (LookupSource::Lookup, NetworkKind::V6, IpAddr::V4(_)) => {
                use std::net::Ipv6Addr;
                (IpAddr::V6(Ipv6Addr::UNSPECIFIED), self.prefix_len)
            }
            (_, NetworkKind::V6, IpAddr::V6(v6)) => (IpAddr::V6(v6), self.prefix_len),
            (_, _, ip) => unreachable!("unexpected lookup result state for network: {ip:?}"),
        };

        // Mask the IP to the network address
        let network_ip = mask_ip(ip, prefix);
        IpNetwork::new(network_ip, prefix).map_err(MaxMindDbError::InvalidNetwork)
    }

    /// Returns the record's byte offset in the data section, or `None` if
    /// the network has no record.
    ///
    /// If several networks share a record, use the offset as a cache key
    /// to avoid decoding it repeatedly. Keep the cache local to this
    /// database. Offsets can change when you update the file.
    #[inline]
    pub fn offset(&self) -> Option<usize> {
        self.data_offset
    }

    /// Decodes the record into a [`crate::geoip2`] type or your own Serde type.
    ///
    /// Returns `Ok(None)` if the network has no record. If the record is
    /// present, this method returns `Ok(Some(value))` or a decoding error.
    ///
    /// # Example
    ///
    /// You can borrow strings from the database and omit fields you don't
    /// need. Here the struct selects just the country code from a City record.
    ///
    /// ```
    /// use maxminddb::Reader;
    /// use serde::Deserialize;
    ///
    /// #[derive(Deserialize)]
    /// struct Record<'a> {
    ///     #[serde(borrow)]
    ///     country: Country<'a>,
    /// }
    ///
    /// #[derive(Deserialize)]
    /// struct Country<'a> {
    ///     iso_code: &'a str,
    /// }
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let reader = Reader::open_readfile("test-data/test-data/GeoIP2-City-Test.mmdb")?;
    /// let result = reader.lookup("89.160.20.128".parse()?)?;
    /// let record: Record = result.decode()?.unwrap();
    /// assert_eq!(record.country.iso_code, "SE");
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Both fields are required in this example. Use `Option<T>` for fields
    /// that may be absent, or [`decode_path()`](Self::decode_path) for a
    /// single optional value.
    ///
    /// # Numeric types
    ///
    /// When Serde requests one of these types directly, the decoder accepts
    /// the matching MMDB type and any listed narrower type.
    ///
    /// | Rust type | Accepted MMDB types |
    /// | --- | --- |
    /// | `u16` | uint16 |
    /// | `u32` | uint16, uint32 |
    /// | `u64` | uint16, uint32, uint64 |
    /// | `u128` | uint16, uint32, uint64, uint128 |
    /// | `i32` | uint16, int32 |
    /// | `f32` | float |
    /// | `f64` | float, double |
    ///
    /// The entire source range must fit. For example, a uint32 value of 1
    /// decodes into `u64` but fails for `u16` and `i32`. A custom visitor
    /// receives the widened value through the requested type's visit method.
    ///
    /// For `u8`, `i8`, `i16`, `i64`, and `i128`, the decoder passes the stored
    /// type to Serde's visitor. The visitor decides which values to accept.
    /// Serde also applies its own conversion rules to values it buffers,
    /// such as flattened fields.
    ///
    /// # Enum variants
    ///
    /// For an externally tagged enum, encode a variant with data as a
    /// single-entry map. The key is the UTF-8 variant name and the value
    /// is its payload. For example, `Message::Text("hello")` corresponds to
    /// `{"Text": "hello"}`. A bare `"Text"` cannot supply a payload.
    ///
    /// For unit variants, Serde's derive accepts a string name or a zero-based
    /// index encoded as uint16, uint32, or uint64. In map form, a unit variant
    /// skips the value. This lets a `#[serde(other)]` variant accept an unknown
    /// variant with data.
    ///
    /// # Decoding limits
    ///
    /// The decoder counts the work needed to expand a record. Each call
    /// has these limits once it enters a map or array.
    ///
    /// - **65,536 values.** The decoder counts a container's declared
    ///   children before Serde can allocate space for them. Each map entry
    ///   contributes two values.
    /// - **2 MiB of strings and bytes.** The first 32 bytes of each schema
    ///   identifier, such as a field or variant name, do not count toward
    ///   this limit. The value limit caps this allowance at another 2 MiB.
    ///
    /// The decoder counts a shared value each time it expands it. Exceeding
    /// either limit returns [`MaxMindDbError::ResourceLimit`].
    ///
    /// The decoder checks the type of each map key it reads. When it skips
    /// an entire map, it skips the keys and values without following pointers.
    /// Use [`Reader::verify()`](crate::Reader::verify) to check the whole database.
    ///
    /// `deserialize_any`, enums, newtype structs, and
    /// [`crate::deserialize_any_with_raw_strings()`] start counting before
    /// the decoder knows the stored type. A direct request for a typed
    /// scalar such as a string does not start these counters.
    ///
    /// A schema can set lower limits. For example, [`crate::geoip2::City`]
    /// and [`crate::geoip2::Enterprise`] accept at most
    /// [`crate::geoip2::MAX_SUBDIVISIONS`] subdivisions. A longer list that
    /// reaches their visitor returns [`MaxMindDbError::Decoding`]. Malformed
    /// data or a decoder limit can cause an earlier error. For custom
    /// collections, check the length before allocating. Custom deserializers
    /// that bypass Serde's map and sequence methods must bound their own work.
    ///
    /// # Nesting and stack space
    ///
    /// The decoder allows 512 levels. Each map, array, and pointer counts
    /// as one level. A pointer to a map takes two levels. Pointers to
    /// struct field or enum variant names do not count. A newtype enum
    /// variant counts once for its wrapper map.
    ///
    /// Unknown fields and [`serde::de::IgnoredAny`] have a separate limit
    /// of 128 levels from the point where skipping starts. Exceeding a
    /// depth limit returns [`MaxMindDbError::InvalidDatabase`]. A
    /// `Deserialize` implementation that catches errors, such as an untagged
    /// enum, can replace that error.
    ///
    /// Deeply nested values can exhaust the thread stack before reaching
    /// the limit. Stack use depends on the target type, build profile, and
    /// platform. For example, at 512 levels on x86-64 Linux, a default
    /// debug build used about 0.6 to 0.8 MiB for `serde_json::Value` but
    /// over 2 MiB for a recursive struct with a dozen fields. Consider a
    /// larger stack for wide recursive types or unoptimized builds with
    /// debug assertions disabled.
    #[inline]
    pub fn decode<T>(&self) -> Result<Option<T>, MaxMindDbError>
    where
        T: Deserialize<'a>,
    {
        let Some(offset) = self.data_offset else {
            return Ok(None);
        };

        let mut decoder = self.decoder(offset)?;
        T::deserialize(&mut decoder)
            .map(Some)
            .map_err(|error| error.with_invalid_database_offset_base(self.reader.pointer_base))
    }

    /// Decodes one value without deserializing the rest of the record.
    ///
    /// Use [`path!`](crate::path) to select map keys and array elements.
    /// Indexes start at zero. Negative indexes count from the end, so
    /// `-1` selects the last element. An empty path decodes the record.
    ///
    /// If the record, key, or array element is missing, this returns
    /// `Ok(None)`. Using a key on an array or an index on a map returns a
    /// decoding error. The selected value must match the requested type
    /// under the same rules as [`decode()`](Self::decode).
    ///
    /// Navigation and decoding share the value and byte limits described
    /// in [`decode()`](Self::decode). Navigation skips unrelated pointer
    /// targets. A [`MaxMindDbError::ResourceLimit`] includes the path reached
    /// when the decoder hit the limit.
    ///
    /// # Example
    ///
    /// ```
    /// use maxminddb::{path, Reader};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let reader = Reader::open_readfile("test-data/test-data/GeoIP2-City-Test.mmdb")?;
    /// let result = reader.lookup("89.160.20.128".parse()?)?;
    ///
    /// let country: Option<&str> = result.decode_path(&path!["country", "iso_code"])?;
    /// let region: Option<&str> = result.decode_path(&path!["subdivisions", 0, "names", "en"])?;
    /// assert_eq!(country, Some("SE"));
    /// assert!(region.is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub fn decode_path<T>(&self, path: &[PathElement<'_>]) -> Result<Option<T>, MaxMindDbError>
    where
        T: Deserialize<'a>,
    {
        self.decode_path_relative(path)
            .map_err(|error| error.with_invalid_database_offset_base(self.reader.pointer_base))
    }

    #[inline]
    fn decode_path_relative<T>(&self, path: &[PathElement<'_>]) -> Result<Option<T>, MaxMindDbError>
    where
        T: Deserialize<'a>,
    {
        let Some(offset) = self.data_offset else {
            return Ok(None);
        };

        let mut decoder = self.decoder(offset)?;

        // Navigate through the path, tracking position for error context
        for (i, element) in path.iter().enumerate() {
            // Closure to add path context to errors during navigation.
            // Shows path up to and including the current element where the error occurred.
            let with_path =
                |e: crate::decoder::DecoderError| add_path_context(e.into(), &path[..=i]);

            match *element {
                PathElement::Key(key) => {
                    let header_offset = decoder.offset();
                    let (size, type_num) = decoder.consume_container_header().map_err(with_path)?;
                    if type_num != TYPE_MAP {
                        return Err(container_type_mismatch(
                            type_num,
                            header_offset,
                            &path[..=i],
                            format!("expected map for Key(\"{key}\"), got type {type_num}"),
                        ));
                    }

                    let mut found = false;
                    let key_bytes = key.as_bytes();
                    for _ in 0..size {
                        let k = decoder.read_str_as_bytes().map_err(with_path)?;
                        if k == key_bytes {
                            found = true;
                            break;
                        } else {
                            decoder.skip_value().map_err(with_path)?;
                        }
                    }

                    if !found {
                        decoder.validate_skip_end().map_err(with_path)?;
                        return Ok(None);
                    }
                }
                PathElement::Index(idx) | PathElement::IndexFromEnd(idx) => {
                    let header_offset = decoder.offset();
                    let (size, type_num) = decoder.consume_container_header().map_err(with_path)?;
                    if type_num != TYPE_ARRAY {
                        let elem = match *element {
                            PathElement::Index(i) => format!("Index({i})"),
                            PathElement::IndexFromEnd(i) => format!("IndexFromEnd({i})"),
                            PathElement::Key(_) => unreachable!(),
                        };
                        return Err(container_type_mismatch(
                            type_num,
                            header_offset,
                            &path[..=i],
                            format!("expected array for {elem}, got type {type_num}"),
                        ));
                    }

                    if idx >= size {
                        return Ok(None); // Out of bounds
                    }

                    let actual_idx = match *element {
                        PathElement::Index(i) => i,
                        PathElement::IndexFromEnd(i) => size - 1 - i,
                        PathElement::Key(_) => unreachable!(),
                    };

                    // Skip to the target index
                    for _ in 0..actual_idx {
                        decoder.skip_value().map_err(with_path)?;
                    }
                }
            }
        }

        // Decode the value at the current position
        T::deserialize(&mut decoder)
            .map(Some)
            .map_err(|error| add_path_context(error.into(), path))
    }
}

#[cold]
fn container_type_mismatch(
    type_num: usize,
    offset: usize,
    path: &[PathElement<'_>],
    message: String,
) -> MaxMindDbError {
    if type_num > usize::from(u8::MAX) {
        MaxMindDbError::invalid_database_at(format!("unknown data type: {type_num}"), offset)
    } else {
        MaxMindDbError::decoding_at_path(message, offset, render_path(path))
    }
}

/// Adds path context to a decoding or resource-limit error if it does not
/// already have one.
fn add_path_context(err: MaxMindDbError, path: &[PathElement<'_>]) -> MaxMindDbError {
    match err {
        MaxMindDbError::Decoding {
            message,
            offset,
            path: None,
        } => MaxMindDbError::Decoding {
            message,
            offset,
            path: Some(render_path(path)),
        },
        MaxMindDbError::ResourceLimit {
            message,
            offset,
            path: None,
        } => MaxMindDbError::ResourceLimit {
            message,
            offset,
            path: Some(render_path(path)),
        },
        _ => err,
    }
}

/// Renders path elements as a JSON-pointer-like string (e.g., "/city/names/0").
fn render_path(path: &[PathElement<'_>]) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    for elem in path {
        s.push('/');
        match elem {
            PathElement::Key(k) => s.push_str(k),
            PathElement::Index(i) => write!(s, "{i}").unwrap(),
            PathElement::IndexFromEnd(i) => write!(s, "-{}", (*i as u128) + 1).unwrap(),
        }
    }
    s
}

/// One step in a [`LookupResult::decode_path()`] query.
///
/// You can construct the elements directly or use [`path!`](crate::path).
/// The macro's `-1` corresponds to [`IndexFromEnd(0)`](Self::IndexFromEnd).
///
/// ```
/// use maxminddb::{path, PathElement};
///
/// let last = [PathElement::Key("subdivisions"), PathElement::IndexFromEnd(0)];
/// assert_eq!(path!["subdivisions", -1], last);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathElement<'a> {
    /// Navigate into a map by key.
    Key(&'a str),
    /// Navigate into an array by index (0-based from the start).
    ///
    /// - `Index(0)` - first element
    /// - `Index(1)` - second element
    Index(usize),
    /// Navigate into an array by index from the end.
    ///
    /// - `IndexFromEnd(0)` - last element
    /// - `IndexFromEnd(1)` - second-to-last element
    IndexFromEnd(usize),
}

impl<'a> From<&'a str> for PathElement<'a> {
    fn from(s: &'a str) -> Self {
        PathElement::Key(s)
    }
}

impl From<i32> for PathElement<'_> {
    /// Converts an integer to a path element.
    ///
    /// - Non-negative values become `Index(n)`
    /// - Negative values count from the end, so `-1` selects the last element.
    /// - On 32-bit platforms, `i32::MIN` maps to `IndexFromEnd(usize::MAX)`.
    fn from(n: i32) -> Self {
        signed_index_to_path_element(n as isize)
    }
}

impl From<usize> for PathElement<'_> {
    fn from(n: usize) -> Self {
        PathElement::Index(n)
    }
}

impl From<isize> for PathElement<'_> {
    /// Converts a signed integer to a path element.
    ///
    /// - Non-negative values become `Index(n)`
    /// - Negative values become `IndexFromEnd(-n - 1)`, so `-1` is the last element
    /// - `isize::MIN` saturates to `IndexFromEnd(usize::MAX)` because its
    ///   absolute value is unrepresentable as `isize`
    fn from(n: isize) -> Self {
        signed_index_to_path_element(n)
    }
}

fn signed_index_to_path_element<'a>(n: isize) -> PathElement<'a> {
    if n >= 0 {
        PathElement::Index(n as usize)
    } else {
        let index = n
            .checked_neg()
            .and_then(|n| n.checked_sub(1))
            .map(|n| n as usize)
            .unwrap_or(usize::MAX);
        PathElement::IndexFromEnd(index)
    }
}

/// Builds an array of [`PathElement`] values for [`LookupResult::decode_path()`].
///
/// Use `&str` for map keys and `i32`, `isize`, or `usize` for array indexes.
/// Zero selects the first element, and `-1` selects the last.
///
/// # Examples
///
/// ```
/// use maxminddb::{Reader, path};
/// use std::net::IpAddr;
///
/// let reader = Reader::open_readfile("test-data/test-data/GeoIP2-City-Test.mmdb").unwrap();
/// let ip: IpAddr = "89.160.20.128".parse().unwrap();
/// let result = reader.lookup(ip).unwrap();
///
/// // Navigate to country.iso_code
/// let iso_code: Option<String> = result.decode_path(&path!["country", "iso_code"]).unwrap();
///
/// // Navigate to subdivisions[0].names.en
/// let subdiv: Option<String> = result.decode_path(&path!["subdivisions", 0, "names", "en"]).unwrap();
/// ```
///
/// ```
/// use maxminddb::{Reader, path};
/// use std::net::IpAddr;
///
/// let reader = Reader::open_readfile("test-data/test-data/MaxMind-DB-test-decoder.mmdb").unwrap();
/// let ip: IpAddr = "::1.1.1.0".parse().unwrap();
/// let result = reader.lookup(ip).unwrap();
///
/// // Access the last element of an array
/// let last: Option<u32> = result.decode_path(&path!["array", -1]).unwrap();
/// assert_eq!(last, Some(3));
///
/// // Access the second-to-last element
/// let second_to_last: Option<u32> = result.decode_path(&path!["array", -2]).unwrap();
/// assert_eq!(second_to_last, Some(2));
/// ```
#[macro_export]
macro_rules! path {
    ($($elem:expr),* $(,)?) => {
        [$($crate::PathElement::from($elem)),*]
    };
}

/// Masks an IP address to its network address given a prefix length.
fn mask_ip(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            if prefix >= 32 {
                IpAddr::V4(v4)
            } else {
                let int: u32 = v4.into();
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix)
                };
                IpAddr::V4((int & mask).into())
            }
        }
        IpAddr::V6(v6) => {
            if prefix >= 128 {
                IpAddr::V6(v6)
            } else {
                let int: u128 = v6.into();
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix)
                };
                IpAddr::V6((int & mask).into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mask_ipv4() {
        let ip: IpAddr = "192.168.1.100".parse().unwrap();
        assert_eq!(mask_ip(ip, 24), "192.168.1.0".parse::<IpAddr>().unwrap());
        assert_eq!(mask_ip(ip, 16), "192.168.0.0".parse::<IpAddr>().unwrap());
        assert_eq!(mask_ip(ip, 32), "192.168.1.100".parse::<IpAddr>().unwrap());
        assert_eq!(mask_ip(ip, 0), "0.0.0.0".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn test_mask_ipv6() {
        let ip: IpAddr = "2001:db8:85a3::8a2e:370:7334".parse().unwrap();
        assert_eq!(
            mask_ip(ip, 64),
            "2001:db8:85a3::".parse::<IpAddr>().unwrap()
        );
        assert_eq!(mask_ip(ip, 32), "2001:db8::".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn test_path_element_debug() {
        assert_eq!(format!("{:?}", PathElement::Key("test")), "Key(\"test\")");
        assert_eq!(format!("{:?}", PathElement::Index(5)), "Index(5)");
        assert_eq!(
            format!("{:?}", PathElement::IndexFromEnd(0)),
            "IndexFromEnd(0)"
        );
    }

    #[test]
    fn test_path_element_from_str() {
        let elem: PathElement = "key".into();
        assert_eq!(elem, PathElement::Key("key"));
    }

    #[test]
    fn test_path_element_from_i32() {
        // Positive values become Index
        let elem: PathElement = PathElement::from(0i32);
        assert_eq!(elem, PathElement::Index(0));

        let elem: PathElement = PathElement::from(5i32);
        assert_eq!(elem, PathElement::Index(5));

        // Negative values become IndexFromEnd
        // -1 → IndexFromEnd(0) (last element)
        let elem: PathElement = PathElement::from(-1i32);
        assert_eq!(elem, PathElement::IndexFromEnd(0));

        // -2 → IndexFromEnd(1) (second-to-last)
        let elem: PathElement = PathElement::from(-2i32);
        assert_eq!(elem, PathElement::IndexFromEnd(1));

        // -3 → IndexFromEnd(2)
        let elem: PathElement = PathElement::from(-3i32);
        assert_eq!(elem, PathElement::IndexFromEnd(2));
    }

    #[test]
    fn test_path_element_from_usize() {
        let elem: PathElement = PathElement::from(0usize);
        assert_eq!(elem, PathElement::Index(0));

        let elem: PathElement = PathElement::from(42usize);
        assert_eq!(elem, PathElement::Index(42));
    }

    #[test]
    fn test_path_element_from_isize() {
        let elem: PathElement = PathElement::from(0isize);
        assert_eq!(elem, PathElement::Index(0));

        let elem: PathElement = PathElement::from(-1isize);
        assert_eq!(elem, PathElement::IndexFromEnd(0));

        let elem: PathElement = PathElement::from(isize::MIN);
        assert_eq!(elem, PathElement::IndexFromEnd(usize::MAX));
    }

    #[test]
    fn test_path_macro_keys_only() {
        let p = path!["country", "iso_code"];
        assert_eq!(p.len(), 2);
        assert_eq!(p[0], PathElement::Key("country"));
        assert_eq!(p[1], PathElement::Key("iso_code"));
    }

    #[test]
    fn test_path_macro_mixed() {
        let p = path!["subdivisions", 0, "names", "en"];
        assert_eq!(p.len(), 4);
        assert_eq!(p[0], PathElement::Key("subdivisions"));
        assert_eq!(p[1], PathElement::Index(0));
        assert_eq!(p[2], PathElement::Key("names"));
        assert_eq!(p[3], PathElement::Key("en"));
    }

    #[test]
    fn test_path_macro_negative_indexes() {
        let p = path!["array", -1];
        assert_eq!(p.len(), 2);
        assert_eq!(p[0], PathElement::Key("array"));
        assert_eq!(p[1], PathElement::IndexFromEnd(0)); // last element

        let p = path!["data", -2, "value"];
        assert_eq!(p[1], PathElement::IndexFromEnd(1)); // second-to-last
    }

    #[test]
    fn test_path_macro_trailing_comma() {
        let p = path!["a", "b",];
        assert_eq!(p.len(), 2);
    }

    #[test]
    fn test_path_macro_empty() {
        let p: [PathElement; 0] = path![];
        assert_eq!(p.len(), 0);
    }

    #[test]
    fn test_render_path() {
        assert_eq!(render_path(&[]), "");
        assert_eq!(render_path(&[PathElement::Key("city")]), "/city");
        assert_eq!(
            render_path(&[PathElement::Key("city"), PathElement::Key("names")]),
            "/city/names"
        );
        assert_eq!(
            render_path(&[PathElement::Key("arr"), PathElement::Index(0)]),
            "/arr/0"
        );
        assert_eq!(
            render_path(&[PathElement::Key("arr"), PathElement::Index(42)]),
            "/arr/42"
        );
        // IndexFromEnd(0) = last = -1, IndexFromEnd(1) = second-to-last = -2
        assert_eq!(
            render_path(&[PathElement::Key("arr"), PathElement::IndexFromEnd(0)]),
            "/arr/-1"
        );
        assert_eq!(
            render_path(&[PathElement::Key("arr"), PathElement::IndexFromEnd(1)]),
            "/arr/-2"
        );
        assert_eq!(
            render_path(&[PathElement::IndexFromEnd(isize::MAX as usize)]),
            format!("/-{}", (isize::MAX as u128) + 1)
        );
        assert_eq!(
            render_path(&[PathElement::IndexFromEnd(usize::MAX)]),
            format!("/-{}", (usize::MAX as u128) + 1)
        );
    }

    #[test]
    fn test_decode_path_error_includes_path() {
        use crate::Reader;

        let reader = Reader::open_readfile("test-data/test-data/GeoIP2-City-Test.mmdb").unwrap();
        let ip: IpAddr = "89.160.20.128".parse().unwrap();
        let result = reader.lookup(ip).unwrap();

        // Try to navigate with Index on a map (root is a map, not array)
        let err = result
            .decode_path::<String>(&[PathElement::Index(0)])
            .unwrap_err();
        let err_str = err.to_string();
        assert!(
            err_str.contains("path: /0"),
            "error should include path context: {err_str}"
        );
        assert!(
            err_str.contains("expected array"),
            "error should mention expected type: {err_str}"
        );

        // Try to navigate deeper and fail at second element
        let err = result
            .decode_path::<String>(&[PathElement::Key("city"), PathElement::Index(0)])
            .unwrap_err();
        let err_str = err.to_string();
        assert!(
            err_str.contains("path: /city/0"),
            "error should include full path to failure: {err_str}"
        );
    }

    #[test]
    fn test_overflowing_extended_navigation_type_is_invalid_database() {
        let err = container_type_mismatch(
            256,
            7,
            &[PathElement::Key("city")],
            "unused mismatch".to_owned(),
        );

        assert!(matches!(err, MaxMindDbError::InvalidDatabase { .. }));
        assert!(err.to_string().contains("unknown data type: 256"));
    }

    #[test]
    fn test_resource_limit_error_includes_path() {
        let err = add_path_context(
            MaxMindDbError::resource_limit_at("too many values", 7),
            &[PathElement::Key("subdivisions")],
        );

        assert!(matches!(
            err,
            MaxMindDbError::ResourceLimit {
                path: Some(ref path),
                ..
            } if path == "/subdivisions"
        ));
    }
}
