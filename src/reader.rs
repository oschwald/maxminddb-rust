//! MaxMind DB reader implementation.

use std::fs;
use std::net::IpAddr;
use std::path::Path;

use ipnetwork::IpNetwork;
use serde::Deserialize;

#[cfg(feature = "mmap")]
pub use memmap2::Mmap;
#[cfg(feature = "mmap")]
use memmap2::MmapOptions;
#[cfg(feature = "mmap")]
use std::fs::File;

use crate::decoder;
use crate::error::MaxMindDbError;
use crate::metadata::Metadata;
use crate::result::{LookupResult, LookupSource, NetworkKind};
use crate::within::{IpInt, Within, WithinNode, WithinOptions};

/// Size of the data section separator (16 zero bytes).
const DATA_SECTION_SEPARATOR_SIZE: usize = 16;
const METADATA_START_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";

const LOOKUP_INDEX_BITS_V4: usize = 10;
const LOOKUP_INDEX_BITS_V6: usize = 4;
const LOOKUP_INDEX_SUB_BITS_V6: usize = 8;

// Lookups shift addresses by these widths, and the IPv6 walk shifts its first
// 64-bit word by the stored depth.
const _: () = assert!(LOOKUP_INDEX_BITS_V4 > 0 && LOOKUP_INDEX_BITS_V4 < 32);
const _: () = assert!(LOOKUP_INDEX_BITS_V6 > 0 && LOOKUP_INDEX_BITS_V6 < 64);
const _: () = assert!(LOOKUP_INDEX_BITS_V6 + LOOKUP_INDEX_SUB_BITS_V6 < 64);

#[derive(Clone, Copy)]
#[repr(C, packed)]
struct IndexEntry {
    node: u32,
    depth: u8,
}

struct LookupIndex {
    ipv4: Box<[IndexEntry; 1 << LOOKUP_INDEX_BITS_V4]>,
    ipv6: [IndexEntry; 1 << LOOKUP_INDEX_BITS_V6],
    /// Top nibble (`0..16`) covered by `ipv6_sub`, or `u8::MAX` if unused.
    ipv6_sub_nibble: u8,
    ipv6_sub: Option<Box<[IndexEntry; 1 << LOOKUP_INDEX_SUB_BITS_V6]>>,
}

// The documentation gives these sizes: 5,120 bytes for IPv4 and up to 1,360 for IPv6.
const _: () = assert!(std::mem::size_of::<[IndexEntry; 1 << LOOKUP_INDEX_BITS_V4]>() == 5120);
const _: () = assert!(std::mem::size_of::<[IndexEntry; 1 << LOOKUP_INDEX_BITS_V6]>() == 80);
const _: () = assert!(std::mem::size_of::<[IndexEntry; 1 << LOOKUP_INDEX_SUB_BITS_V6]>() == 1280);

impl LookupIndex {
    // Every slot starts at the root, which is the same as a direct walk.
    fn direct(ipv4_start: usize) -> Self {
        let root = |node: usize| IndexEntry {
            node: node as u32,
            depth: 0,
        };
        Self {
            ipv4: Box::new([root(ipv4_start); 1 << LOOKUP_INDEX_BITS_V4]),
            ipv6: [root(0); 1 << LOOKUP_INDEX_BITS_V6],
            ipv6_sub_nibble: u8::MAX,
            ipv6_sub: None,
        }
    }
}

/// An open MaxMind DB database.
///
/// Use [`open_readfile()`](Self::open_readfile) to read a file, or
/// [`from_source()`](Self::from_source) for a buffer you already have.
/// The `mmap` feature also provides `Reader::open_mmap()`.
///
/// The reader holds the source `S` and builds a prefix index when it opens
/// the database. The index uses 5,120 bytes to skip up to ten tree levels
/// for IPv4 and up to 1,360 bytes to skip up to twelve for IPv6. Reuse the
/// reader across lookups. Results and borrowed fields can live as long as
/// the reader.
///
/// Opening a database checks the metadata and layout. Call
/// [`verify()`](Self::verify) to check the tree and the records it references.
pub struct Reader<S: AsRef<[u8]>> {
    pub(crate) buf: S,
    /// Cached `Metadata::node_count` for `Reader` search-tree traversal.
    /// Use this instead of `metadata.node_count` for traversal invariants.
    node_count: usize,
    lookup_index: LookupIndex,
    pub(crate) pointer_base: usize,
    pub(crate) data_section_len: usize,
    record_size: u16,
    is_ipv6: bool,
    v4_network_kind: NetworkKind,
    /// Bit depth at which ipv4_start was found (0-96). Used to calculate
    /// correct prefix lengths for IPv4 lookups in IPv6 databases. Always 0
    /// for IPv4-only databases.
    pub(crate) ipv4_start_bit_depth: usize,
    /// Cached bytes per node derived from `Metadata::record_size` for `Reader`.
    /// Use this instead of `metadata.record_size` in lookup hot paths.
    node_byte_size: usize,
    pub(crate) ipv4_start: usize,
    metadata_start: usize,
    /// Database metadata.
    metadata: Metadata,
}

impl<S: AsRef<[u8]>> std::fmt::Debug for Reader<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reader")
            .field("buf_len", &self.buf.as_ref().len())
            .field("metadata", &self.metadata)
            .field("ipv4_start", &self.ipv4_start)
            .field("ipv4_start_bit_depth", &self.ipv4_start_bit_depth)
            .field("pointer_base", &self.pointer_base)
            .field("data_section_len", &self.data_section_len)
            .field("metadata_start", &self.metadata_start)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "mmap")]
impl Reader<Mmap> {
    /// Opens a read-only memory mapping of the database file.
    ///
    /// # Safety
    ///
    /// You must ensure that no process modifies or truncates the file while
    /// the reader exists. Either operation can cause undefined behavior.
    ///
    /// # Example
    ///
    /// ```
    /// # #[cfg(feature = "mmap")]
    /// # {
    /// // SAFETY: The database file will not be modified while the reader exists.
    /// let reader = unsafe {
    ///     maxminddb::Reader::open_mmap("test-data/test-data/GeoIP2-City-Test.mmdb")
    /// }.unwrap();
    /// # }
    /// ```
    pub unsafe fn open_mmap<P: AsRef<Path>>(database: P) -> Result<Reader<Mmap>, MaxMindDbError> {
        let file_read = File::open(database)?;
        let mmap = MmapOptions::new()
            .map(&file_read)
            .map_err(MaxMindDbError::Mmap)?;
        Reader::from_source(mmap)
    }
}

impl Reader<Vec<u8>> {
    /// Reads the entire database file into memory.
    ///
    /// The reader owns the bytes. You can close, replace, or remove the file
    /// after this call returns.
    ///
    /// # Example
    ///
    /// ```
    /// let reader = maxminddb::Reader::open_readfile(
    ///     "test-data/test-data/GeoIP2-City-Test.mmdb").unwrap();
    /// ```
    pub fn open_readfile<P: AsRef<Path>>(database: P) -> Result<Reader<Vec<u8>>, MaxMindDbError> {
        let buf: Vec<u8> = fs::read(&database)?; // IO error converted via #[from]
        Reader::from_source(buf)
    }
}

impl<'de, S: AsRef<[u8]>> Reader<S> {
    /// Opens a database from a source that implements `AsRef<[u8]>`.
    ///
    /// Pass an owned buffer such as a `Vec<u8>` or borrow a slice with
    /// `Reader::from_source(&buf[..])`. The reader keeps the source without
    /// copying the database. You can share the reader between threads if
    /// the source implements `Sync`.
    ///
    /// A custom source must return the same bytes on every call to
    /// `as_ref()`. If a later slice no longer covers the data section,
    /// decoding a record returns [`MaxMindDbError::InvalidDatabase`].
    /// Other operations, including tree traversal, may panic on a shorter
    /// slice.
    ///
    /// # Example
    ///
    /// ```
    /// use std::fs;
    /// let buf = fs::read("test-data/test-data/GeoIP2-City-Test.mmdb").unwrap();
    /// let reader = maxminddb::Reader::from_source(buf).unwrap();
    /// ```
    pub fn from_source(buf: S) -> Result<Reader<S>, MaxMindDbError> {
        let metadata_start = find_metadata_start(buf.as_ref())?;
        // find_metadata_start returns the offset after the marker; the marker
        // bytes are not part of the data section and must stay out of limits.
        let data_section_end = metadata_marker_start(metadata_start)?;
        let metadata_bytes = &buf.as_ref()[metadata_start..];
        let mut type_decoder = decoder::Decoder::for_metadata(metadata_bytes);
        let metadata = match Metadata::deserialize(&mut type_decoder) {
            Ok(metadata) => metadata,
            Err(error) => {
                // Keep the original error unless we can identify an unsupported version.
                if let Ok(Some(major)) =
                    decoder::Decoder::for_metadata(metadata_bytes).metadata_major_version()
                {
                    validate_major_version(major)?;
                }
                return Err(error.with_invalid_database_offset_base(metadata_start));
            }
        };
        validate_metadata_for_reader(&metadata)?;

        let search_tree_size =
            search_tree_size_bytes(metadata.node_count as usize, metadata.record_size as usize)?;
        let record_size = metadata.record_size;
        let node_count = metadata.node_count as usize;
        let node_byte_size = record_size as usize / 4;
        let pointer_base = search_tree_size
            .checked_add(DATA_SECTION_SEPARATOR_SIZE)
            .ok_or_else(|| {
                MaxMindDbError::invalid_database(
                    "the MaxMind DB file's search tree extends beyond the file",
                )
            })?;
        validate_search_tree_layout(pointer_base, data_section_end)?;
        let data_section_len = data_section_end - pointer_base;

        let is_ipv6 = metadata.ip_version == 6;
        let mut reader = Reader {
            buf,
            record_size,
            is_ipv6,
            v4_network_kind: NetworkKind::V4,
            node_count,
            node_byte_size,
            pointer_base,
            data_section_len,
            metadata_start,
            metadata,
            ipv4_start: 0,
            ipv4_start_bit_depth: 0,
            lookup_index: LookupIndex::direct(0),
        };
        let (ipv4_start, ipv4_start_bit_depth) = reader.find_ipv4_start();
        reader.ipv4_start = ipv4_start;
        reader.ipv4_start_bit_depth = ipv4_start_bit_depth;
        if is_ipv6 {
            reader.v4_network_kind = if ipv4_start < node_count {
                NetworkKind::V4InV6Subtree
            } else {
                NetworkKind::V6
            };
        }
        reader.build_lookup_index();

        Ok(reader)
    }

    /// Returns the metadata the reader checked when opening the database.
    #[inline]
    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    /// Looks up an IP address without decoding the record.
    ///
    /// A miss is a successful lookup. [`LookupResult::has_data()`] returns
    /// `false`, and [`LookupResult::network()`] gives the range with no data.
    /// For a match, use [`LookupResult::decode()`] to read a record or
    /// [`LookupResult::decode_path()`] to read a field.
    ///
    /// # Errors
    ///
    /// Returns [`MaxMindDbError::InvalidInput`] for an IPv6 address in an
    /// IPv4-only database. Returns [`MaxMindDbError::InvalidDatabase`] if the
    /// lookup uses all address bits without reaching a leaf or if the record
    /// points outside the data section.
    ///
    /// # Examples
    ///
    /// Read the English city name if the record includes one.
    ///
    /// ```
    /// use maxminddb::{geoip2, Reader};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let reader = Reader::open_readfile("test-data/test-data/GeoIP2-City-Test.mmdb")?;
    /// let result = reader.lookup("89.160.20.128".parse()?)?;
    /// if let Some(city) = result.decode::<geoip2::City>()? {
    ///     if let Some(name) = city.city.names.english {
    ///         println!("{name}");
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// You can also borrow a single field from the database.
    ///
    /// ```
    /// use maxminddb::{path, Reader};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let reader = Reader::open_readfile("test-data/test-data/GeoIP2-City-Test.mmdb")?;
    /// let result = reader.lookup("89.160.20.128".parse()?)?;
    /// let country: Option<&str> = result.decode_path(&path!["country", "iso_code"])?;
    /// assert_eq!(country, Some("SE"));
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    pub fn lookup(&'de self, address: IpAddr) -> Result<LookupResult<'de, S>, MaxMindDbError> {
        match address {
            IpAddr::V4(v4) => {
                let (pointer, prefix_len) = self.find_address_in_tree_v4(v4.into());
                self.lookup_result(
                    pointer,
                    (self.ipv4_start_bit_depth + prefix_len) as u8,
                    address,
                    self.v4_network_kind,
                )
            }
            IpAddr::V6(v6) => {
                if !self.is_ipv6 {
                    return Err(MaxMindDbError::invalid_input(
                        "cannot look up IPv6 address in IPv4-only database",
                    ));
                }

                let (pointer, prefix_len) = self.find_address_in_tree_v6(v6.into());
                self.lookup_result(pointer, prefix_len as u8, address, NetworkKind::V6)
            }
        }
    }

    /// Iterates over the whole database.
    ///
    /// This calls [`within()`](Self::within) with `0.0.0.0/0` for an IPv4
    /// database or `::/0` for an IPv6 database. By default, the iterator
    /// skips IPv4 aliases and networks without a record. See [`WithinOptions`].
    ///
    /// A crafted file of tens of megabytes can block for a long time before
    /// the iterator returns the next result, so a check between results cannot
    /// stop it in time. If you do not trust the file, call
    /// [`verify()`](Self::verify) first and iterate on a thread that can block.
    /// To check for interrupts or yield before the next result, use
    /// [`Within::next_with_budget()`].
    ///
    /// # Example
    ///
    /// Print the first ten networks with data.
    ///
    /// ```
    /// use maxminddb::Reader;
    ///
    /// # fn main() -> Result<(), maxminddb::MaxMindDbError> {
    /// let reader = Reader::open_readfile("test-data/test-data/GeoIP2-City-Test.mmdb")?;
    /// for result in reader.networks(Default::default())?.take(10) {
    ///     println!("{}", result?.network()?);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn networks(&'de self, options: WithinOptions) -> Result<Within<'de, S>, MaxMindDbError> {
        let cidr = if self.metadata.ip_version == 6 {
            IpNetwork::V6("::/0".parse().unwrap())
        } else {
            IpNetwork::V4("0.0.0.0/0".parse().unwrap())
        };
        self.within(cidr, options)
    }

    /// Iterates over whole database networks that overlap a CIDR range.
    ///
    /// If the requested range lies inside a larger network, the iterator
    /// returns that network in full. By default, it skips aliases and
    /// networks without a record, but includes empty maps and arrays.
    /// See [`WithinOptions`] to change these defaults.
    ///
    /// In an IPv6 database, the reader searches for IPv4 addresses under
    /// `::/96`. The iterator reports networks in that subtree as IPv4 even
    /// if you requested an IPv6 range. If the search reaches a record
    /// before the subtree begins, it reports an IPv6 network even for an
    /// IPv4 query.
    ///
    /// # Errors
    ///
    /// An IPv6 range in an IPv4-only database returns
    /// [`MaxMindDbError::InvalidInput`]. Check each item for errors during
    /// iteration. See [`Within`] for when iteration stops.
    ///
    /// # Examples
    ///
    /// Print the English city names for a subnet.
    ///
    /// ```
    /// use maxminddb::{geoip2, Reader};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let reader = Reader::open_readfile("test-data/test-data/GeoIP2-City-Test.mmdb")?;
    /// let subnet = "89.160.20.0/24".parse()?;
    /// for result in reader.within(subnet, Default::default())? {
    ///     let lookup = result?;
    ///     if let Some(city) = lookup.decode::<geoip2::City>()? {
    ///         println!("{}: {:?}", lookup.network()?, city.city.names.english);
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Use `0.0.0.0/0` to visit the entire IPv4 range.
    ///
    /// ```
    /// use maxminddb::Reader;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let reader = Reader::open_readfile("test-data/test-data/GeoIP2-City-Test.mmdb")?;
    /// let range = "0.0.0.0/0".parse()?;
    /// for result in reader.within(range, Default::default())? {
    ///     println!("{}", result?.network()?);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// A single address can match a larger network.
    ///
    /// ```
    /// use maxminddb::Reader;
    ///
    /// let reader = Reader::open_readfile(
    ///     "test-data/test-data/GeoIP2-City-Test.mmdb").unwrap();
    /// let mut results = reader
    ///     .within("89.160.20.128/32".parse().unwrap(), Default::default())
    ///     .unwrap();
    /// let lookup = results.next().unwrap().unwrap();
    /// assert_eq!(lookup.network().unwrap(), "89.160.20.128/25".parse().unwrap());
    /// assert!(results.next().is_none());
    /// ```
    ///
    /// These queries return a network in the other address family.
    ///
    /// ```
    /// use maxminddb::Reader;
    ///
    /// for (database, cidr, expected) in [
    ///     ("GeoIP2-City-Test.mmdb", "::89.160.20.128/128", "89.160.20.128/25"),
    ///     ("MaxMind-DB-no-ipv4-search-tree.mmdb", "200.0.2.1/32", "::/64"),
    /// ] {
    ///     let reader = Reader::open_readfile(format!("test-data/test-data/{database}")).unwrap();
    ///     let mut results = reader.within(cidr.parse().unwrap(), Default::default()).unwrap();
    ///     let lookup = results.next().unwrap().unwrap();
    ///     assert_eq!(lookup.network().unwrap(), expected.parse().unwrap());
    ///     assert!(results.next().is_none());
    /// }
    /// ```
    ///
    /// Find networks without records.
    ///
    /// ```
    /// use maxminddb::{Reader, WithinOptions};
    ///
    /// let reader = Reader::open_readfile(
    ///     "test-data/test-data/MaxMind-DB-test-mixed-24.mmdb").unwrap();
    ///
    /// let opts = WithinOptions::default().include_networks_without_data();
    /// for result in reader.within("1.0.0.0/8".parse().unwrap(), opts).unwrap() {
    ///     let lookup = result.unwrap();
    ///     if !lookup.has_data() {
    ///         println!("Network {} has no data", lookup.network().unwrap());
    ///     }
    /// }
    /// ```
    pub fn within(
        &'de self,
        cidr: IpNetwork,
        options: WithinOptions,
    ) -> Result<Within<'de, S>, MaxMindDbError> {
        if self.metadata.ip_version == 4 && matches!(cidr, IpNetwork::V6(_)) {
            return Err(MaxMindDbError::invalid_input(
                "cannot iterate IPv6 network in IPv4-only database",
            ));
        }
        let ip_address = cidr.network();
        let prefix_len = cidr.prefix() as usize;
        let ip_int = IpInt::new(ip_address);
        let bit_count = ip_int.bit_count();

        let mut node = self.start_node(bit_count);
        let node_count = self.node_count;
        let has_ipv4_subtree = self.has_ipv4_subtree();
        let remaining_visits = max_node_visits(node_count);

        let mut stack: Vec<WithinNode> = Vec::with_capacity(bit_count - prefix_len);

        // `bit_count == 32` means the caller requested an IPv4 CIDR. In an
        // IPv6 database with no IPv4 subtree, `start_node(32)` can already be a
        // terminal IPv6 record reached by walking the all-zero prefix. Do not
        // read that terminal value as a tree node; yield the containing IPv6
        // network instead, matching lookup behavior.
        if bit_count == 32
            && self.metadata.ip_version == 6
            && !has_ipv4_subtree
            && node >= node_count
        {
            stack.push(WithinNode {
                node,
                ip_int: IpInt::V6(0),
                prefix_len: self.ipv4_start_bit_depth,
            });

            return Ok(Within {
                reader: self,
                node_count,
                has_ipv4_subtree,
                stack,
                options,
                remaining_visits,
            });
        }

        // Traverse down the tree to the level that matches the cidr mark
        let mut depth = 0_usize;
        for i in 0..prefix_len {
            // `read_node` is only valid for internal search-tree nodes.
            if node >= node_count {
                // We've hit a data node or dead end before we exhausted our prefix.
                // This means the requested CIDR is contained in a single record.
                break;
            }

            let bit = ip_int.get_bit(i);
            node = self.read_node(node, bit as usize);
            depth = i + 1; // We've now traversed i+1 bits (bits 0 through i)

            if node >= node_count {
                // We've hit a data node or dead end before we exhausted our prefix.
                // This means the requested CIDR is contained in a single record.
                break;
            }
        }

        // Always push the node - it could be:
        // - A data node (> node_count): will be yielded as a single record
        // - The empty node (== node_count): will be skipped unless include_networks_without_data
        // - An internal node (< node_count): will be traversed to find all contained records
        stack.push(WithinNode {
            node,
            ip_int,
            prefix_len: depth,
        });

        let within = Within {
            reader: self,
            node_count,
            has_ipv4_subtree,
            stack,
            options,
            remaining_visits,
        };

        Ok(within)
    }

    // `pointer` is the node where the tree walk stopped:
    //   - `> node_count`: a data-section pointer to resolve.
    //   - `== node_count`: the placeholder empty terminal, so no data.
    //   - `< node_count`: the walk used every address bit and is still on an
    //     internal node. A valid tree cannot do this, so the tree is corrupt,
    //     for example because a record points back to an ancestor.
    #[inline(always)]
    fn lookup_result(
        &'de self,
        pointer: usize,
        prefix_len: u8,
        address: IpAddr,
        network_kind: NetworkKind,
    ) -> Result<LookupResult<'de, S>, MaxMindDbError> {
        if pointer > self.node_count {
            let data_offset = self.resolve_data_pointer(pointer)?;
            Ok(LookupResult::new_found(
                self,
                data_offset,
                prefix_len,
                address,
                LookupSource::Lookup,
                network_kind,
            ))
        } else if pointer == self.node_count {
            Ok(LookupResult::new_not_found(
                self,
                prefix_len,
                address,
                LookupSource::Lookup,
                network_kind,
            ))
        } else {
            Err(search_tree_too_deep_error())
        }
    }

    #[inline(always)]
    fn find_address_in_tree_v4(&self, ip: u32) -> (usize, usize) {
        let node_count = self.node_count;
        let entry = self.lookup_index.ipv4[(ip >> (32 - LOOKUP_INDEX_BITS_V4)) as usize];
        let (node, depth) = (entry.node as usize, entry.depth as usize);
        if node >= node_count {
            return (node, depth);
        }

        let buf = self.buf.as_ref();
        match self.record_size {
            24 => find_address_in_tree_v4::<RecordSize24>(buf, node, depth, node_count, ip),
            28 => find_address_in_tree_v4::<RecordSize28>(buf, node, depth, node_count, ip),
            32 => find_address_in_tree_v4::<RecordSize32>(buf, node, depth, node_count, ip),
            _ => unreachable!("record_size is validated in Reader::from_source"),
        }
    }

    #[inline(always)]
    fn find_address_in_tree_v6(&self, ip: u128) -> (usize, usize) {
        let node_count = self.node_count;
        let nibble = (ip >> (128 - LOOKUP_INDEX_BITS_V6)) as usize;
        let entry = if nibble == self.lookup_index.ipv6_sub_nibble as usize {
            let sub_idx = ((ip >> (128 - LOOKUP_INDEX_BITS_V6 - LOOKUP_INDEX_SUB_BITS_V6))
                & ((1 << LOOKUP_INDEX_SUB_BITS_V6) - 1)) as usize;
            if let Some(sub) = &self.lookup_index.ipv6_sub {
                sub[sub_idx]
            } else {
                self.lookup_index.ipv6[nibble]
            }
        } else {
            self.lookup_index.ipv6[nibble]
        };
        let (node, depth) = (entry.node as usize, entry.depth as usize);
        if node >= node_count {
            return (node, depth);
        }

        let buf = self.buf.as_ref();
        match self.record_size {
            24 => find_address_in_tree_v6::<RecordSize24>(buf, node, depth, node_count, ip),
            28 => find_address_in_tree_v6::<RecordSize28>(buf, node, depth, node_count, ip),
            32 => find_address_in_tree_v6::<RecordSize32>(buf, node, depth, node_count, ip),
            _ => unreachable!("record_size is validated in Reader::from_source"),
        }
    }

    #[inline]
    fn start_node(&self, length: usize) -> usize {
        if length == 128 {
            0
        } else {
            self.ipv4_start
        }
    }

    #[inline]
    fn has_ipv4_subtree(&self) -> bool {
        self.metadata.ip_version == 6 && self.ipv4_start < self.node_count
    }

    /// Find the IPv4 start node and the bit depth at which it was found.
    /// Returns (node, depth) where depth is how far into the tree we traversed.
    fn find_ipv4_start(&self) -> (usize, usize) {
        if self.metadata.ip_version != 6 {
            return (0, 0);
        }

        // We are looking up an IPv4 address in an IPv6 tree. Skip over the
        // first 96 nodes.
        let mut node: usize = 0;
        for i in 0_u8..96 {
            if node >= self.node_count {
                return (node, i as usize);
            }
            node = self.read_node(node, 0);
        }
        (node, 96)
    }

    fn build_lookup_index(&mut self) {
        // Borrow the tree and the tables separately so the tables allocated in
        // from_source are filled in place.
        let Self {
            buf,
            record_size,
            node_count,
            ipv4_start,
            is_ipv6,
            lookup_index,
            ..
        } = self;
        let tree = buf.as_ref();
        let fill = match record_size {
            24 => fill_lookup_index::<RecordSize24>,
            28 => fill_lookup_index::<RecordSize28>,
            32 => fill_lookup_index::<RecordSize32>,
            _ => unreachable!("record_size is validated in Reader::from_source"),
        };
        fill(
            tree,
            *node_count,
            &mut lookup_index.ipv4[..],
            *ipv4_start,
            0,
        );
        if *is_ipv6 {
            fill(tree, *node_count, &mut lookup_index.ipv6[..], 0, 0);
            // Global unicast IPv6 traffic sits under `2000::/3` (nibbles 0x2
            // and 0x3), so prefer those before other non-zero nibbles, falling
            // back to nibble 0 if it is the only internal branch.
            let candidate = [2usize, 3, 1]
                .into_iter()
                .chain(4..lookup_index.ipv6.len())
                .chain(std::iter::once(0))
                .find(|&n| {
                    let e = lookup_index.ipv6[n];
                    (e.node as usize) < *node_count
                });
            if let Some(nibble) = candidate {
                let base = lookup_index.ipv6[nibble];
                let mut sub = Box::new([base; 1 << LOOKUP_INDEX_SUB_BITS_V6]);
                fill(
                    tree,
                    *node_count,
                    &mut sub[..],
                    base.node as usize,
                    base.depth,
                );
                lookup_index.ipv6_sub_nibble = nibble as u8;
                lookup_index.ipv6_sub = Some(sub);
            }
        }
    }

    #[inline(always)]
    pub(crate) fn read_node(&self, node_number: usize, index: usize) -> usize {
        let buf = self.buf.as_ref();

        match self.record_size {
            24 => RecordSize24::read_node(buf, node_number, index),
            28 => RecordSize28::read_node(buf, node_number, index),
            32 => RecordSize32::read_node(buf, node_number, index),
            _ => unreachable!("record_size is validated in Reader::from_source"),
        }
    }

    /// Returns the data section, excluding the metadata marker.
    ///
    /// `AsRef` is a safe trait, so a source may return a different slice on
    /// each call. Slicing with checked bounds here keeps every decoder within
    /// the slice it reads, even if the source shrank after the reader was
    /// opened.
    #[inline]
    pub(crate) fn data_section(&self) -> Result<&[u8], MaxMindDbError> {
        self.buf
            .as_ref()
            .get(self.pointer_base..self.pointer_base + self.data_section_len)
            .ok_or_else(source_shrank_error)
    }

    /// Resolves a pointer from the search tree to an offset in the data section.
    #[inline]
    pub(crate) fn resolve_data_pointer(&self, pointer: usize) -> Result<usize, MaxMindDbError> {
        let resolved = pointer
            .checked_sub(self.node_count)
            .and_then(|p| p.checked_sub(DATA_SECTION_SEPARATOR_SIZE))
            .ok_or_else(|| {
                MaxMindDbError::invalid_database(
                    "the MaxMind DB file's data pointer resolves to an invalid location",
                )
            })?;
        // Reject offsets at or beyond the marker-excluding data section length.
        if resolved >= self.data_section_len {
            return Err(MaxMindDbError::invalid_database(
                "the MaxMind DB file's data pointer resolves to an invalid location",
            ));
        }

        Ok(resolved)
    }

    /// Checks the database structure and the records reachable from the tree.
    ///
    /// Use this after downloading or generating a database. Opening a reader
    /// does not run this check. Verification walks the tree and keeps track
    /// of distinct record offsets and pointer targets. On large databases this
    /// can take time and memory. The tree walk allocates 3 bytes for each node,
    /// which is at most half the size of the tree, and up to 1 bit for each
    /// byte of the data section.
    ///
    /// The reader checks the metadata, the search tree, the 16 zero bytes
    /// between the tree and the data section, and the records the tree
    /// references. In both metadata and records, map keys must be UTF-8
    /// strings, inline or behind one pointer. A pointer cannot target another
    /// pointer.
    ///
    /// # Limits and errors
    ///
    /// - Branches of the tree can share nodes. A walk of all paths, including
    ///   those through IPv4 aliases, must not visit more than 128 nodes for
    ///   each node in the tree, or 1,048,576 nodes if that is larger. A larger
    ///   number returns [`MaxMindDbError::ResourceLimit`]. A valid database
    ///   that shares nodes to an extreme degree can exceed this limit.
    /// - If the memory for the tree walk is not available, verification returns
    ///   [`MaxMindDbError::ResourceLimit`].
    /// - Verification allows 128 levels of nesting. Each map, array, and
    ///   pointer counts as one level, even when the target was checked
    ///   earlier. Deeper values return [`MaxMindDbError::InvalidDatabase`].
    /// - For each of the metadata and data sections, the work limit is eight
    ///   times the section length in bytes. Each visited value and each
    ///   string byte checked costs one unit. Exceeding this limit returns
    ///   [`MaxMindDbError::ResourceLimit`].
    ///
    /// Verification and [`LookupResult::decode()`] have different limits.
    /// A record can fit the 512-level decode limit and fail verification.
    /// Conversely, a verified record can still exceed the decoder's limits
    /// when it expands shared values or fail to match your Rust type.
    ///
    /// # Example
    ///
    /// ```
    /// use maxminddb::Reader;
    ///
    /// let reader = Reader::open_readfile("test-data/test-data/GeoIP2-City-Test.mmdb").unwrap();
    /// reader.verify().expect("Database should be valid");
    /// ```
    pub fn verify(&self) -> Result<(), MaxMindDbError> {
        let metadata_start = find_metadata_start(self.buf.as_ref())?;
        let data_section_end = metadata_marker_start(metadata_start)?;
        self.verify_metadata(metadata_start, data_section_end)?;
        self.verify_database(data_section_end)
    }

    fn verify_metadata(
        &self,
        metadata_start: usize,
        data_section_end: usize,
    ) -> Result<(), MaxMindDbError> {
        // Metadata deserialization intentionally ignores unknown fields. Verify
        // the original value graph as well so an invalid or cyclic pointer in
        // an unknown field cannot hide behind the cached typed representation.
        let metadata_bytes = &self.buf.as_ref()[metadata_start..];
        let mut decoder = decoder::Decoder::new(metadata_bytes, 0);
        decoder
            .skip_value_for_verification(&mut decoder::VerificationState::new(metadata_bytes.len()))
            .map_err(|error| error.with_invalid_database_offset_base(metadata_start))?;

        let m = &self.metadata;

        validate_metadata_for_reader(m)?;
        if m.database_type.is_empty() {
            return Err(MaxMindDbError::invalid_database(
                "database_type - Expected: non-empty string Actual: \"\"",
            ));
        }
        if m.description.is_empty() {
            return Err(MaxMindDbError::invalid_database(
                "description - Expected: non-empty map Actual: {}",
            ));
        }
        validate_search_tree_layout(self.pointer_base, data_section_end)?;
        Ok(())
    }

    fn verify_database(&self, data_section_end: usize) -> Result<(), MaxMindDbError> {
        let offsets = SearchTreeWalk::run(self)?.offsets;
        self.verify_data_section_separator()?;
        self.verify_data_section(offsets, data_section_end)
    }

    fn verify_data_section_separator(&self) -> Result<(), MaxMindDbError> {
        let separator_start = self.node_count * self.node_byte_size;
        let separator_end = separator_start + DATA_SECTION_SEPARATOR_SIZE;

        if separator_end > self.buf.as_ref().len() {
            return Err(MaxMindDbError::invalid_database_at(
                "data section separator extends past end of file",
                separator_start,
            ));
        }

        let separator = &self.buf.as_ref()[separator_start..separator_end];

        for &b in separator {
            if b != 0 {
                return Err(MaxMindDbError::invalid_database_at(
                    format!("unexpected byte in data separator: {separator:?}"),
                    separator_start,
                ));
            }
        }
        Ok(())
    }

    fn verify_data_section(
        &self,
        offsets: RecordOffsets,
        data_section_end: usize,
    ) -> Result<(), MaxMindDbError> {
        let data_section = &self.buf.as_ref()[self.pointer_base..data_section_end];
        let mut verification_state = decoder::VerificationState::new(data_section.len());

        verification_state.reserve_roots(offsets.len());

        // Verify each offset from the search tree points to valid, decodable data.
        // The offsets are in order so that, when a database has more than one
        // problem, every call reports the same one.
        for offset in offsets.iter() {
            if offset >= data_section.len() {
                return Err(MaxMindDbError::invalid_database_at(
                    format!(
                        "search tree pointer is beyond data section (len: {})",
                        data_section.len()
                    ),
                    offset,
                )
                .with_invalid_database_offset_base(self.pointer_base));
            }

            let mut dec = decoder::Decoder::new(data_section, offset);

            // Try to skip/decode the value to verify it's valid
            dec.skip_value_for_verification(&mut verification_state)
                .map_err(|error| error.with_invalid_database_offset_base(self.pointer_base))?;
        }

        Ok(())
    }

    // Fuzzing compares indexed lookups with a direct walk from the root.
    #[cfg(any(test, feature = "fuzzing"))]
    #[doc(hidden)]
    pub fn without_lookup_index(mut self) -> Self {
        self.lookup_index = LookupIndex::direct(self.ipv4_start);
        self
    }
}

/// Checks the search tree and collects the offsets of its records.
///
/// Branches can share nodes, so a node can have many paths to it. The walk
/// includes IPv4 aliases and counts one visit for each path, but it reads the
/// nodes below a known node again only if their number of visits is at least
/// `u16::MAX`. Each such subtree uses at least 65,535 visits of the limit, so
/// there are few of them.
struct SearchTreeWalk<'a, S: AsRef<[u8]>> {
    reader: &'a Reader<S>,
    offsets: RecordOffsets,
    /// The number of visits below and including each node. This is 0 for an
    /// unknown node and `u16::MAX` if the number is `u16::MAX` or more.
    visits: Vec<u16>,
    /// The number of levels below and including each known node.
    heights: Vec<u8>,
    remaining_visits: u64,
    bit_count: usize,
    #[cfg(test)]
    nodes_read: usize,
}

impl<'a, S: AsRef<[u8]>> SearchTreeWalk<'a, S> {
    fn run(reader: &'a Reader<S>) -> Result<Self, MaxMindDbError> {
        // The reader checked that the file holds all nodes. A node has at
        // least 6 bytes, so these take at most half the size of the tree.
        let mut walk = Self {
            reader,
            offsets: RecordOffsets::for_reader(reader)?,
            visits: try_zeroed(reader.node_count)?,
            heights: try_zeroed(reader.node_count)?,
            remaining_visits: max_node_visits(reader.node_count),
            bit_count: if reader.metadata.ip_version == 6 {
                128
            } else {
                32
            },
            #[cfg(test)]
            nodes_read: 0,
        };
        walk.visit(0, 0)?;
        Ok(walk)
    }

    /// Visits a node and returns the number of levels in its subtree. The
    /// address length limits the recursion.
    fn visit(&mut self, node: usize, depth: usize) -> Result<u8, MaxMindDbError> {
        let known_height = self.heights[node];
        if depth >= self.bit_count || depth + usize::from(known_height) > self.bit_count {
            // For a known node, this error wins even if a full walk would reach
            // the limit on visits first. A tree that is too deep is always
            // corrupt.
            return Err(search_tree_too_deep_error());
        }
        let known_visits = self.visits[node];
        if known_visits != 0 && known_visits != u16::MAX {
            self.count_visits(known_visits.into())?;
            return Ok(known_height);
        }

        let remaining_before = self.remaining_visits;
        self.count_visits(1)?;
        #[cfg(test)]
        {
            self.nodes_read += 1;
        }
        let mut child_height = 0;
        for side in 0..2 {
            let child = self.reader.read_node(node, side);
            if child < self.reader.node_count {
                child_height = child_height.max(self.visit(child, depth + 1)?);
            } else if child > self.reader.node_count {
                self.offsets
                    .insert(self.reader.resolve_data_pointer(child)?);
            }
        }

        let visits = remaining_before - self.remaining_visits;
        self.visits[node] = u16::try_from(visits).unwrap_or(u16::MAX);
        self.heights[node] = child_height + 1;
        Ok(child_height + 1)
    }

    fn count_visits(&mut self, visits: u64) -> Result<(), MaxMindDbError> {
        self.remaining_visits = self
            .remaining_visits
            .checked_sub(visits)
            .ok_or_else(too_many_visits_error)?;
        Ok(())
    }
}

/// The distinct record offsets that the search tree references.
///
/// This holds one bit for each byte of the data section that a tree record can
/// address. A tree can reach the same record hundreds of millions of times,
/// so adding a known offset must be fast.
struct RecordOffsets {
    words: Vec<u64>,
}

impl RecordOffsets {
    fn for_reader<S: AsRef<[u8]>>(reader: &Reader<S>) -> Result<Self, MaxMindDbError> {
        let first_record = (reader.node_count + DATA_SECTION_SEPARATOR_SIZE) as u64;
        let addressable = (1_u64 << reader.record_size).saturating_sub(first_record);
        let addressable = usize::try_from(addressable).unwrap_or(usize::MAX);
        Self::new(reader.data_section_len.min(addressable))
    }

    fn new(max_offsets: usize) -> Result<Self, MaxMindDbError> {
        Ok(Self {
            words: try_zeroed(max_offsets.div_ceil(64))?,
        })
    }

    /// Adds an offset, which must be less than the maximum number of offsets.
    #[inline]
    fn insert(&mut self, offset: usize) {
        self.words[offset / 64] |= 1 << (offset % 64);
    }

    fn len(&self) -> usize {
        self.words
            .iter()
            .map(|word| word.count_ones() as usize)
            .sum()
    }

    /// Returns the offsets in ascending order.
    fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.words.iter().enumerate().flat_map(|(index, &word)| {
            let mut rest = word;
            std::iter::from_fn(move || {
                if rest == 0 {
                    return None;
                }
                let bit = rest.trailing_zeros() as usize;
                rest &= rest - 1;
                Some(index * 64 + bit)
            })
        })
    }
}

/// Returns a vector of zeros, or an error if the memory is not available. The
/// sizes depend on the file, so a large file must not end the process.
fn try_zeroed<T: Clone + Default>(len: usize) -> Result<Vec<T>, MaxMindDbError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(len)
        .map_err(|error| MaxMindDbError::ResourceLimit {
            message: format!("cannot allocate memory to verify the search tree: {error}"),
            offset: None,
            path: None,
        })?;
    values.resize(len, T::default());
    Ok(values)
}

/// Returns how many internal nodes a walk of all paths can visit.
///
/// A tree without shared nodes needs `node_count` visits. Valid databases can
/// need more: IPv6 aliases share the IPv4 subtree, and some writers store
/// identical subtrees once. The largest need measured in such databases was
/// 19 times the node count. The minimum allows small databases to share more.
pub(crate) fn max_node_visits(node_count: usize) -> u64 {
    (node_count as u64).saturating_mul(128).max(1 << 20)
}

fn validate_record_size(record_size: u16) -> Result<(), MaxMindDbError> {
    if matches!(record_size, 24 | 28 | 32) {
        Ok(())
    } else {
        Err(MaxMindDbError::invalid_database(format!(
            "record_size - Expected: 24, 28, or 32 Actual: {}",
            record_size
        )))
    }
}

fn validate_major_version(major: u16) -> Result<(), MaxMindDbError> {
    if major != 2 {
        return Err(MaxMindDbError::invalid_database(format!(
            "binary_format_major_version - Expected: 2 Actual: {major}"
        )));
    }
    Ok(())
}

fn validate_metadata_for_reader(metadata: &Metadata) -> Result<(), MaxMindDbError> {
    validate_major_version(metadata.binary_format_major_version)?;
    // Minor format versions are intended to be forward-compatible.
    if metadata.ip_version != 4 && metadata.ip_version != 6 {
        return Err(MaxMindDbError::invalid_database(format!(
            "ip_version - Expected: 4 or 6 Actual: {}",
            metadata.ip_version
        )));
    }
    if metadata.node_count == 0 {
        return Err(MaxMindDbError::invalid_database(
            "node_count - Expected: positive integer Actual: 0",
        ));
    }
    metadata.build_time()?;
    validate_record_size(metadata.record_size)
}

fn search_tree_size_bytes(node_count: usize, record_size: usize) -> Result<usize, MaxMindDbError> {
    node_count
        .checked_mul(record_size)
        .map(|size| size / 4)
        .ok_or_else(|| {
            MaxMindDbError::invalid_database(
                "search tree size calculation overflowed or is impossibly large",
            )
        })
}

fn validate_search_tree_layout(
    pointer_base: usize,
    data_section_end: usize,
) -> Result<(), MaxMindDbError> {
    if pointer_base > data_section_end {
        return Err(MaxMindDbError::invalid_database(
            "the MaxMind DB file's search tree extends beyond the metadata section",
        ));
    }
    Ok(())
}

// Each slot gets the node and depth that a direct walk reaches after the
// slot's prefix bits.
fn fill_lookup_index<R: SearchTreeRecord>(
    tree: &[u8],
    node_count: usize,
    entries: &mut [IndexEntry],
    node: usize,
    depth: u8,
) {
    assert!(node_count <= tree.len() / R::NODE_BYTES);
    // SAFETY: `node_count <= tree.len() / R::NODE_BYTES` proves `tree` has at
    // least `node_count * R::NODE_BYTES` readable bytes without overflow.
    unsafe { fill_lookup_index_unchecked::<R>(tree.as_ptr(), node_count, entries, node, depth) };
}

unsafe fn fill_lookup_index_unchecked<R: SearchTreeRecord>(
    tree: *const u8,
    node_count: usize,
    entries: &mut [IndexEntry],
    node: usize,
    depth: u8,
) {
    if node >= node_count || entries.len() == 1 {
        // All supported record widths fit in u32. Preserve terminal nodes
        // verbatim, including invalid data pointers, so lookup still
        // reports the same errors and prefix lengths as a direct walk.
        entries.fill(IndexEntry {
            node: node as u32,
            depth,
        });
        return;
    }
    let (left, right) = entries.split_at_mut(entries.len() / 2);
    let left_node = R::read_node_unchecked(tree, node, 0);
    let right_node = R::read_node_unchecked(tree, node, 1);
    fill_lookup_index_unchecked::<R>(tree, node_count, left, left_node, depth + 1);
    fill_lookup_index_unchecked::<R>(tree, node_count, right, right_node, depth + 1);
}

trait SearchTreeRecord {
    const NODE_BYTES: usize;
    /// Byte offset of the right child's 4-byte window within a node
    /// (`Self::CHILD_OFFSET + 4 == Self::NODE_BYTES`).
    const CHILD_OFFSET: usize = Self::NODE_BYTES - 4;

    #[inline(always)]
    fn read_node(buf: &[u8], node_number: usize, index: usize) -> usize {
        assert!(index <= 1);
        let offset = node_number
            .checked_mul(Self::NODE_BYTES)
            .and_then(|base| base.checked_add(index * Self::CHILD_OFFSET))
            .and_then(|off| off.checked_add(4))
            .expect("search-tree offset overflow");
        assert!(offset <= buf.len());
        // SAFETY: `index <= 1` and `buf` has at least
        // `node_number * Self::NODE_BYTES + index * Self::CHILD_OFFSET + 4`
        // readable bytes.
        unsafe { Self::read_node_unchecked(buf.as_ptr(), node_number, index) }
    }

    /// # Safety
    /// `index <= 1`, and `tree` must point to at least
    /// `node_number * Self::NODE_BYTES + index * Self::CHILD_OFFSET + 4`
    /// readable bytes without address overflow. Because
    /// `Self::CHILD_OFFSET + 4 == Self::NODE_BYTES`, having
    /// `node_number < node_count` and `node_count * Self::NODE_BYTES` readable
    /// bytes always satisfies this.
    #[inline(always)]
    unsafe fn read_node_unchecked(tree: *const u8, node_number: usize, index: usize) -> usize {
        let offset = node_number * Self::NODE_BYTES + index * Self::CHILD_OFFSET;
        let bytes = tree.add(offset).cast::<[u8; 4]>().read_unaligned();
        Self::decode_word(u32::from_be_bytes(bytes), index)
    }

    fn decode_word(word: u32, index: usize) -> usize;
}

struct RecordSize24;

impl SearchTreeRecord for RecordSize24 {
    const NODE_BYTES: usize = 6;

    #[inline(always)]
    fn decode_word(word: u32, index: usize) -> usize {
        // Both four-byte windows stay inside the six-byte node. The left
        // child occupies the high three bytes; the right occupies the low three.
        ((word >> ((1 - index) * 8)) & 0x00FF_FFFF) as usize
    }
}

struct RecordSize28;

impl SearchTreeRecord for RecordSize28 {
    const NODE_BYTES: usize = 7;

    #[inline(always)]
    fn decode_word(word: u32, index: usize) -> usize {
        // The left window ends at the shared nibble byte; the right starts
        // there. Each child and its shared nibble fit in a single word.
        if index == 0 {
            ((word >> 8) | ((word << 20) & 0x0F00_0000)) as usize
        } else {
            (word & 0x0FFF_FFFF) as usize
        }
    }
}

struct RecordSize32;

impl SearchTreeRecord for RecordSize32 {
    const NODE_BYTES: usize = 8;

    #[inline(always)]
    fn decode_word(word: u32, _index: usize) -> usize {
        word as usize
    }
}

#[inline(always)]
fn find_address_in_tree_v4<R: SearchTreeRecord>(
    buf: &[u8],
    start_node: usize,
    start_depth: usize,
    node_count: usize,
    ip: u32,
) -> (usize, usize) {
    debug_assert!(start_depth < 32);
    let mut node = start_node;
    if node >= node_count {
        return (node, start_depth);
    }
    assert!(node_count <= buf.len() / R::NODE_BYTES);
    let tree = buf.as_ptr();
    let mut bits = ip << start_depth;
    for i in start_depth..32 {
        // SAFETY: `node < node_count`, `index <= 1`, and `buf.len() >= node_count * R::NODE_BYTES`.
        node = unsafe { R::read_node_unchecked(tree, node, (bits >> 31) as usize) };
        bits <<= 1;
        if node >= node_count {
            return (node, i + 1);
        }
    }
    (node, 32)
}

#[inline(always)]
fn find_address_in_tree_v6<R: SearchTreeRecord>(
    buf: &[u8],
    start_node: usize,
    start_depth: usize,
    node_count: usize,
    ip: u128,
) -> (usize, usize) {
    // The first half shifts by start_depth, so it must stay within one word.
    debug_assert!(start_depth < 64);
    let mut node = start_node;
    if node >= node_count {
        return (node, start_depth);
    }
    assert!(node_count <= buf.len() / R::NODE_BYTES);
    let tree = buf.as_ptr();

    // Walk 64-bit halves rather than shifting a u128 at every node.
    let mut bits = ((ip >> 64) as u64) << start_depth;
    for i in start_depth..64 {
        // SAFETY: `node < node_count`, `index <= 1`, and `buf.len() >= node_count * R::NODE_BYTES`.
        node = unsafe { R::read_node_unchecked(tree, node, (bits >> 63) as usize) };
        bits <<= 1;
        if node >= node_count {
            return (node, i + 1);
        }
    }

    let mut bits = ip as u64;
    for i in 64..128 {
        // SAFETY: `node < node_count`, `index <= 1`, and `buf.len() >= node_count * R::NODE_BYTES`.
        node = unsafe { R::read_node_unchecked(tree, node, (bits >> 63) as usize) };
        bits <<= 1;
        if node >= node_count {
            return (node, i + 1);
        }
    }
    (node, 128)
}

/// Error for a search-tree walk that uses every address bit without reaching
/// a data record or the empty terminal. A valid tree is at most as deep as the
/// address, so this means the tree is corrupt, usually through a cycle.
#[cold]
pub(crate) fn search_tree_too_deep_error() -> MaxMindDbError {
    MaxMindDbError::invalid_database(
        "search tree appears to have a cycle or invalid structure (used the full address bit length without reaching a record)",
    )
}

/// Error for a walk that visits too many nodes because many branches lead to
/// the same nodes. A valid tree can also share nodes.
#[cold]
pub(crate) fn too_many_visits_error() -> MaxMindDbError {
    MaxMindDbError::ResourceLimit {
        message: "visited too many search tree nodes".to_owned(),
        offset: None,
        path: None,
    }
}

fn find_metadata_start(buf: &[u8]) -> Result<usize, MaxMindDbError> {
    memchr::memmem::rfind(buf, METADATA_START_MARKER)
        .map(|x| x + METADATA_START_MARKER.len())
        .ok_or_else(|| {
            MaxMindDbError::invalid_database("could not find MaxMind DB metadata in file")
        })
}

fn metadata_marker_start(metadata_start: usize) -> Result<usize, MaxMindDbError> {
    metadata_start
        .checked_sub(METADATA_START_MARKER.len())
        .ok_or_else(|| MaxMindDbError::invalid_database("invalid metadata marker location"))
}

#[cold]
#[inline(never)]
fn source_shrank_error() -> MaxMindDbError {
    MaxMindDbError::invalid_database(
        "the MaxMind DB source returned a shorter buffer than when the reader was opened",
    )
}

#[cfg(test)]
mod tests {
    use super::{
        fill_lookup_index, find_address_in_tree_v4, find_address_in_tree_v6, max_node_visits,
        try_zeroed, validate_metadata_for_reader, IndexEntry, Reader, RecordOffsets, RecordSize24,
        RecordSize28, RecordSize32, SearchTreeRecord, SearchTreeWalk, DATA_SECTION_SEPARATOR_SIZE,
        LOOKUP_INDEX_BITS_V4, LOOKUP_INDEX_BITS_V6, LOOKUP_INDEX_SUB_BITS_V6,
    };
    use crate::{LookupResult, MaxMindDbError, PathElement, Within, WithinOptions, WithinStep};
    use ipnetwork::IpNetwork;
    use serde::Deserialize;
    use std::net::IpAddr;

    const TEST_RECORD_SIZES: &[usize] = &[24, 28, 32];

    #[test]
    fn readers_build_prefix_tables_that_skip_tree_levels() {
        // Tables with only root entries still give correct lookups, so check
        // that some slots reach the full index depth.
        let max_depth = |entries: &[IndexEntry]| entries.iter().map(|e| e.depth).max();
        for (family, has_ipv4, has_ipv6) in [
            ("ipv4", true, false),
            ("ipv6", false, true),
            ("mixed", true, true),
        ] {
            let reader = open_test_reader(&format!("MaxMind-DB-test-{family}-24.mmdb"));
            if has_ipv4 {
                let depth = max_depth(&reader.lookup_index.ipv4[..]);
                assert_eq!(depth, Some(LOOKUP_INDEX_BITS_V4 as u8), "{family}");
            }
            if has_ipv6 {
                let depth = max_depth(&reader.lookup_index.ipv6[..]);
                assert_eq!(depth, Some(LOOKUP_INDEX_BITS_V6 as u8), "{family}");
                let sub = reader
                    .lookup_index
                    .ipv6_sub
                    .as_ref()
                    .expect("IPv6 database should build second-level index");
                let sub_depth = max_depth(&sub[..]);
                assert_eq!(
                    sub_depth,
                    Some((LOOKUP_INDEX_BITS_V6 + LOOKUP_INDEX_SUB_BITS_V6) as u8),
                    "{family}"
                );
            }
        }
    }

    #[test]
    fn ipv4_walk_matches_bitwise_reference() {
        fn reference(reader: &Reader<Vec<u8>>, ip: u32) -> (usize, usize) {
            let mut node = reader.ipv4_start;
            for depth in 0..32 {
                if node >= reader.node_count {
                    return (node, depth);
                }
                let bit = (ip >> (31 - depth)) & 1;
                node = reader.read_node(node, bit as usize);
            }
            (node, 32)
        }

        for bits in TEST_RECORD_SIZES {
            for family in ["ipv4", "mixed"] {
                let name = format!("MaxMind-DB-test-{family}-{bits}.mmdb");
                let indexed = open_test_reader(&name);
                let direct = open_test_reader(&name).without_lookup_index();
                let mut addresses = vec![0, u32::MAX];
                addresses.extend((0..32).map(|bit| 1u32 << bit));
                addresses.extend((0..32).map(|bit| u32::MAX >> bit));
                let options = WithinOptions::default().include_networks_without_data();
                for result in indexed.networks(options).unwrap() {
                    if let IpNetwork::V4(n) = result.unwrap().network().unwrap() {
                        addresses.extend([u32::from(n.network()), u32::from(n.broadcast())]);
                    }
                }
                for ip in addresses {
                    let expected = reference(&indexed, ip);
                    for reader in [&indexed, &direct] {
                        assert_eq!(
                            reader.find_address_in_tree_v4(ip),
                            expected,
                            "{name}: {ip:x}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn ipv6_walk_matches_bitwise_reference() {
        // The one-bit-at-a-time walk that the two-word walk replaced.
        fn reference(reader: &Reader<Vec<u8>>, ip: u128) -> (usize, usize) {
            let mut node = 0;
            for i in 0..128 {
                if node >= reader.node_count {
                    return (node, i);
                }
                node = reader.read_node(node, ((ip >> (127 - i)) & 1) as usize);
            }
            (node, 128)
        }

        for bits in [24, 28, 32] {
            for family in ["ipv6", "mixed"] {
                let name = format!("MaxMind-DB-test-{family}-{bits}.mmdb");
                let indexed = open_test_reader(&name);
                let direct = open_test_reader(&name).without_lookup_index();
                let mut addresses = vec![0, u128::MAX];
                addresses.extend((0..128).map(|bit| 1u128 << bit));
                addresses.extend((0..128).map(|bit| u128::MAX >> bit));
                let options = WithinOptions::default()
                    .include_aliased_networks()
                    .include_networks_without_data();
                for result in indexed.networks(options).unwrap() {
                    match result.unwrap().network().unwrap() {
                        IpNetwork::V4(n) => addresses.extend([
                            u128::from(u32::from(n.network())),
                            u128::from(u32::from(n.broadcast())),
                        ]),
                        IpNetwork::V6(n) => {
                            addresses.extend([u128::from(n.network()), u128::from(n.broadcast())])
                        }
                    }
                }
                for ip in addresses {
                    let expected = reference(&indexed, ip);
                    assert_eq!(
                        indexed.find_address_in_tree_v6(ip),
                        expected,
                        "{name}: {ip:x}"
                    );
                    assert_eq!(
                        direct.find_address_in_tree_v6(ip),
                        expected,
                        "{name}: {ip:x}"
                    );
                }
            }
        }
    }

    #[test]
    fn ipv6_walk_preserves_prefixes_across_word_boundaries() {
        for depth in [1, 8, 12, 13, 32, 63, 64, 65, 96, 127, 128] {
            let node_count = depth;
            let data = node_count + 16;
            let mut tree = Vec::new();
            for node in 0..node_count {
                let left = if node + 1 == node_count {
                    data
                } else {
                    node + 1
                };
                tree.extend_from_slice(&(left as u32).to_be_bytes());
                tree.extend_from_slice(&(node_count as u32).to_be_bytes());
            }
            // Zero follows the complete chain. Diverging at any bit must
            // report exactly that bit's empty-network prefix length.
            assert_eq!(
                find_address_in_tree_v6::<RecordSize32>(&tree, 0, 0, node_count, 0),
                (data, depth)
            );
            for bit in 0..depth {
                let ip = 1u128 << (127 - bit);
                assert_eq!(
                    find_address_in_tree_v6::<RecordSize32>(&tree, 0, 0, node_count, ip),
                    (node_count, bit + 1)
                );
            }
            if depth > 12 {
                assert_eq!(
                    find_address_in_tree_v6::<RecordSize32>(&tree, 12, 12, node_count, 0),
                    (data, depth)
                );
            }
        }
    }

    #[test]
    fn packed_28_bit_node_matches_spec_layout() {
        // The MMDB specification places each child's most-significant nibble
        // in the shared byte: [left low 24][left high 4 | right high 4][right low 24].
        // https://maxmind.github.io/MaxMind-DB/#28-bits-medium-database-one-node-is-7-bytes
        let node = [0x23, 0x45, 0x67, 0x18, 0x9A, 0xBC, 0xDE];
        assert_eq!(RecordSize28::read_node(&node, 0, 0), 0x0123_4567);
        assert_eq!(RecordSize28::read_node(&node, 0, 1), 0x089A_BCDE);
        // SAFETY: `node` holds one complete 7-byte node.
        unsafe {
            assert_eq!(
                RecordSize28::read_node_unchecked(node.as_ptr(), 0, 0),
                0x0123_4567
            );
            assert_eq!(
                RecordSize28::read_node_unchecked(node.as_ptr(), 0, 1),
                0x089A_BCDE
            );
        }
    }

    #[test]
    fn truncated_search_tree_panics_before_unchecked_reads() {
        fn check_truncated<R: SearchTreeRecord>() {
            let node_count = 4;
            let short_tree = vec![0u8; node_count * R::NODE_BYTES - 1];
            let mut entries = [IndexEntry { node: 0, depth: 0 }; 4];

            assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                fill_lookup_index::<R>(&short_tree, node_count, &mut entries, 0, 0);
            }))
            .is_err());

            assert!(std::panic::catch_unwind(|| {
                find_address_in_tree_v4::<R>(&short_tree, 0, 0, node_count, 0);
            })
            .is_err());

            assert!(std::panic::catch_unwind(|| {
                find_address_in_tree_v6::<R>(&short_tree, 0, 0, node_count, 0);
            })
            .is_err());

            assert!(std::panic::catch_unwind(|| {
                R::read_node(&short_tree, node_count - 1, 1);
            })
            .is_err());
        }

        check_truncated::<RecordSize24>();
        check_truncated::<RecordSize28>();
        check_truncated::<RecordSize32>();
    }

    #[test]
    fn packed_nodes_round_trip_both_children() {
        type ReadNode = fn(&[u8], usize, usize) -> usize;
        let readers: [(usize, ReadNode); 3] = [
            (24, RecordSize24::read_node),
            (28, RecordSize28::read_node),
            (32, RecordSize32::read_node),
        ];
        for (bits, read_node) in readers {
            let node_size = bits / 4;
            let mask = u32::MAX >> (32 - bits);
            let mut state = 0x4D59_5DF4_D0F3_3173_u64;
            let mut buf = [0u8; 24];
            let samples = if cfg!(miri) { 64 } else { 65_536 };
            for sample in 0..samples {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let (left, right) = match sample {
                    0 => (0, mask),
                    1 => (mask, 0),
                    _ => (state as u32 & mask, (state >> 32) as u32 & mask),
                };
                // Exercise every shared-nibble combination for 28-bit records.
                let (left, right) = if bits == 28 && sample >= 2 {
                    (
                        (left & 0x00FF_FFFF) | ((sample as u32 & 15) << 24),
                        (right & 0x00FF_FFFF) | (((sample as u32 >> 4) & 15) << 24),
                    )
                } else {
                    (left, right)
                };
                let node = sample % 3;
                let start = node * node_size;
                let end = start + node_size;
                let encoded = &mut buf[start..end];
                match bits {
                    24 => {
                        encoded[..3].copy_from_slice(&left.to_be_bytes()[1..]);
                        encoded[3..].copy_from_slice(&right.to_be_bytes()[1..]);
                    }
                    28 => {
                        encoded[..3].copy_from_slice(&left.to_be_bytes()[1..]);
                        encoded[3] = ((left >> 20) as u8 & 0xF0) | (right >> 24) as u8;
                        encoded[4..].copy_from_slice(&right.to_be_bytes()[1..]);
                    }
                    32 => {
                        encoded[..4].copy_from_slice(&left.to_be_bytes());
                        encoded[4..].copy_from_slice(&right.to_be_bytes());
                    }
                    _ => unreachable!(),
                }
                // Include unaligned nodes and end the buffer at this node:
                // neither child may require a byte from the following node.
                assert_eq!(read_node(&buf[..end], node, 0), left as usize);
                assert_eq!(read_node(&buf[..end], node, 1), right as usize);
            }
        }
    }

    #[test]
    fn lookup_index_preserves_records_and_networks() {
        for bits in TEST_RECORD_SIZES {
            for family in ["ipv4", "ipv6", "mixed"] {
                let name = format!("MaxMind-DB-test-{family}-{bits}.mmdb");
                let direct = open_test_reader(&name).without_lookup_index();
                let indexed = open_test_reader(&name);
                // Check both ends of every network, including empty networks and
                // IPv4 aliases. This exercises early terminals and exact prefixes.
                let options = WithinOptions::default()
                    .include_aliased_networks()
                    .include_networks_without_data();
                for result in direct.networks(options).unwrap() {
                    let network = result.unwrap().network().unwrap();
                    for ip in [network.network(), network.broadcast()] {
                        let expected = direct.lookup(ip).unwrap();
                        let actual = indexed.lookup(ip).unwrap();
                        assert_eq!(actual.offset(), expected.offset(), "{name}: {ip}");
                        assert_eq!(actual.network().unwrap(), expected.network().unwrap());
                        assert_eq!(
                            actual.decode::<serde_json::Value>().unwrap(),
                            expected.decode::<serde_json::Value>().unwrap()
                        );
                    }
                }
                // Exercise every 10-bit IPv4 and 4/12-bit IPv6 index entry, including different suffixes.
                for prefix in 0..4096u32 {
                    let v4 = IpAddr::from(std::net::Ipv4Addr::from((prefix << 20) | 0x000a_bcde));
                    let expected = direct.lookup(v4).unwrap();
                    let actual = indexed.lookup(v4).unwrap();
                    assert_eq!(actual.offset(), expected.offset());
                    assert_eq!(actual.network().unwrap(), expected.network().unwrap());
                    if direct.metadata().ip_version == 6 {
                        let v6 = IpAddr::from(std::net::Ipv6Addr::from(
                            (u128::from(prefix) << 116) | 0x1234_5678_9abc_def0,
                        ));
                        let expected = direct.lookup(v6).unwrap();
                        let actual = indexed.lookup(v6).unwrap();
                        assert_eq!(actual.offset(), expected.offset());
                        assert_eq!(actual.network().unwrap(), expected.network().unwrap());
                    }
                }
            }
        }
    }

    #[test]
    fn lookup_index_preserves_missing_ipv4_subtree() {
        let direct = open_test_reader("MaxMind-DB-no-ipv4-search-tree.mmdb").without_lookup_index();
        let indexed = open_test_reader("MaxMind-DB-no-ipv4-search-tree.mmdb");
        for address in [
            "0.0.0.0",
            "1.1.1.1",
            "255.255.255.255",
            "::",
            "::1",
            "ffff::",
        ] {
            let ip = address.parse().unwrap();
            let expected = direct.lookup(ip).unwrap();
            let actual = indexed.lookup(ip).unwrap();
            assert_eq!(actual.offset(), expected.offset());
            assert_eq!(actual.network().unwrap(), expected.network().unwrap());
        }
    }

    #[test]
    fn lookup_index_preserves_corrupt_tree_behavior() {
        let addresses = [
            "0.0.0.0",
            "1.2.3.4",
            "255.255.255.255",
            "::",
            "::1.2.3.4",
            "8000::",
            "ffff::",
        ];
        for &bits in TEST_RECORD_SIZES {
            for family in ["ipv4", "ipv6", "mixed"] {
                let name = format!("MaxMind-DB-test-{family}-{bits}.mmdb");
                let original = open_test_reader(&name);
                let node_count = original.metadata().node_count as usize;
                let mut patched_depths = Vec::new();
                // Patch the root, a node inside the index depth, and nodes on the
                // IPv4 path of IPv6 trees, including the IPv4 start and a node below it.
                for depth in [0, 2, 50, 96, 98] {
                    let Some(node) = zero_path_node(&original, depth) else {
                        continue;
                    };
                    patched_depths.push(depth);
                    // Cycle, empty terminal, separator pointers, and out-of-bounds pointers.
                    for (pointer, sides) in [
                        0,
                        node_count,
                        node_count + 1,
                        node_count + 15,
                        // Largest record value; `1 << 32` overflows a 32-bit usize.
                        (u32::MAX >> (32 - bits)) as usize,
                    ]
                    .into_iter()
                    .flat_map(|pointer| [&[0][..], &[1], &[0, 1]].map(|sides| (pointer, sides)))
                    {
                        let mut bytes = original.buf.clone();
                        for &side in sides {
                            write_record(&mut bytes, bits, node, side, pointer);
                        }
                        let direct = Reader::from_source(bytes.as_slice())
                            .unwrap()
                            .without_lookup_index();
                        for &side in sides {
                            assert_eq!(
                                direct.read_node(node, side),
                                pointer,
                                "{name}: patch failed"
                            );
                        }
                        let indexed = Reader::from_source(bytes.as_slice()).unwrap();
                        for address in addresses {
                            let ip = address.parse().unwrap();
                            match (direct.lookup(ip), indexed.lookup(ip)) {
                                (Ok(expected), Ok(actual)) => {
                                    assert_eq!(actual.offset(), expected.offset());
                                    assert_eq!(
                                        actual.network().unwrap(),
                                        expected.network().unwrap()
                                    );
                                }
                                (Err(expected), Err(actual)) => {
                                    assert_eq!(actual.to_string(), expected.to_string())
                                }
                                _ => panic!(
                                    "{name}: index changed lookup of {ip} after patching \
                                     sides {sides:?} at depth {depth} with {pointer}"
                                ),
                            }
                        }
                    }
                }
                if family == "mixed" {
                    assert!(patched_depths.contains(&98), "{name}: {patched_depths:?}");
                }
            }
        }
    }

    #[test]
    fn test_metadata_validation_rejects_hard_invariants() {
        let reader = open_test_reader("MaxMind-DB-test-ipv4-24.mmdb");
        let metadata = reader.metadata();

        let mut invalid = metadata.clone();
        invalid.binary_format_major_version = 3;
        assert!(matches!(
            validate_metadata_for_reader(&invalid),
            Err(MaxMindDbError::InvalidDatabase { .. })
        ));

        let mut future_minor = metadata.clone();
        future_minor.binary_format_minor_version = u16::MAX;
        validate_metadata_for_reader(&future_minor).unwrap();

        let mut invalid = metadata.clone();
        invalid.ip_version = 5;
        assert!(matches!(
            validate_metadata_for_reader(&invalid),
            Err(MaxMindDbError::InvalidDatabase { .. })
        ));

        let mut invalid = metadata.clone();
        invalid.node_count = 0;
        assert!(matches!(
            validate_metadata_for_reader(&invalid),
            Err(MaxMindDbError::InvalidDatabase { .. })
        ));
    }

    #[test]
    fn test_resolve_data_pointer_rejects_small_pointer() {
        let reader = open_test_reader("MaxMind-DB-test-ipv4-24.mmdb");
        let err = reader
            .resolve_data_pointer(reader.metadata().node_count as usize)
            .unwrap_err();

        assert!(matches!(err, MaxMindDbError::InvalidDatabase { .. }));
    }

    #[test]
    fn test_skip_empty_values_reports_absolute_file_offset() {
        let original = open_test_reader("MaxMind-DB-test-ipv4-24.mmdb");
        let data_offset = original
            .lookup("1.1.1.32".parse().unwrap())
            .unwrap()
            .offset()
            .unwrap();
        let record_start = original.pointer_base + data_offset;
        let expected_offset = original.pointer_base + original.data_section_len;
        let pointer = four_byte_pointer(original.data_section_len);
        let mut bytes = original.buf.clone();
        bytes[record_start..record_start + pointer.len()].copy_from_slice(&pointer);

        let reader = Reader::from_source(bytes).unwrap();
        let options = WithinOptions::default().skip_empty_values();
        let err = reader
            .networks(options)
            .unwrap()
            .find_map(Result::err)
            .expect("iterator should encounter the malformed record");

        assert!(matches!(
            err,
            MaxMindDbError::InvalidDatabase {
                offset: Some(offset),
                ..
            } if offset == expected_offset
        ));
    }

    #[test]
    fn test_verify_rejects_invalid_pointer_in_unknown_metadata_field() {
        let original = open_test_reader("MaxMind-DB-test-ipv4-24.mmdb");
        let metadata_start = original.metadata_start;
        let mut bytes = original.buf.clone();

        assert_eq!(bytes[metadata_start], 0xe9, "unexpected metadata map size");
        bytes[metadata_start] = 0xea; // add one map entry
        bytes.push(0x47); // seven-byte string key
        bytes.extend_from_slice(b"unknown");
        bytes.extend_from_slice(&[0x20, 0xff]); // pointer beyond the metadata buffer

        // Typed metadata parsing skips the unknown value without following its
        // pointer, so normal reader construction remains lazy.
        let reader = Reader::from_source(bytes).unwrap();
        let err = reader.verify().unwrap_err();

        assert!(matches!(
            err,
            MaxMindDbError::InvalidDatabase {
                offset: Some(offset),
                ..
            } if offset == metadata_start + 255
        ));
    }

    #[test]
    fn test_verify_rejects_non_string_key_in_unknown_metadata_field() {
        let original = open_test_reader("MaxMind-DB-test-ipv4-24.mmdb");
        let metadata_start = original.metadata_start;
        let mut bytes = original.buf.clone();

        assert_eq!(bytes[metadata_start], 0xe9, "unexpected metadata map size");
        bytes[metadata_start] = 0xea; // add one map entry
        bytes.push(0x47); // seven-byte string key
        bytes.extend_from_slice(b"unknown");
        bytes.extend_from_slice(&[0xe1, 0xc1, 0x05, 0x00, 0x07]); // {5: false}

        // Typed metadata parsing skips the unknown value, so the reader opens.
        let reader = Reader::from_source(bytes).unwrap();
        let err = reader.verify().unwrap_err();
        assert!(matches!(err, MaxMindDbError::InvalidDatabase { .. }));
        assert!(
            err.to_string()
                .contains("expected string map key, got type 6"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_verify_bounds_overlapping_strings_in_unknown_metadata() {
        let original = open_test_reader("MaxMind-DB-test-ipv4-24.mmdb");
        let metadata_start = original.metadata_start;
        let mut bytes = original.buf.clone();
        assert_eq!(bytes[metadata_start], 0xe9);
        bytes[metadata_start] = 0xea;
        bytes.push(0x47);
        bytes.extend_from_slice(b"unknown");
        bytes.extend_from_slice(&four_byte_pointer(bytes.len() + 5 - metadata_start));

        const COUNT: usize = 64;
        bytes.extend_from_slice(&[0x1d, 0x04, (COUNT - 29) as u8]);
        let strings_offset = bytes.len() + COUNT * 5 - metadata_start;
        for index in 0..COUNT {
            bytes.extend_from_slice(&four_byte_pointer(strings_offset + index * 4));
        }
        // String headers are valid ASCII within the overlapping payloads. A
        // roughly 133 KiB file would otherwise require over 8 MiB of UTF-8 scans.
        for _ in 0..COUNT {
            bytes.extend_from_slice(&[0x5f, 0x01, 0x00, 0x00]);
        }
        bytes.resize(bytes.len() + 65_821 + 65_536, b'a');

        let reader = Reader::from_source(bytes).unwrap();
        let err = reader.verify().unwrap_err();
        assert!(matches!(
            err,
            MaxMindDbError::ResourceLimit { message, offset: Some(offset), path: None }
                if message == "exceeded maximum verification work"
                    && offset == strings_offset + 8 * 4 + 4
        ));
    }

    #[test]
    fn test_verify_shares_work_allowance_across_data_roots() {
        let original = open_test_reader("MaxMind-DB-test-ipv4-24.mmdb");
        let source = &original.buf;
        assert_eq!(original.metadata().record_size, 24);
        let node_count = original.metadata().node_count as usize;

        const ROOT_COUNT: usize = 16;
        let make_reader = |distinct_roots: usize| {
            let mut bytes = source[..original.pointer_base].to_vec();
            let mut leaf_count = 0;
            for record in bytes[..node_count * 6].as_chunks_mut::<3>().0 {
                let pointer = u32::from_be_bytes([0, record[0], record[1], record[2]]) as usize;
                if pointer >= node_count {
                    // Preserve the tree, redirecting both empty and data leaves
                    // to the overlapping string headers in the new data section.
                    let offset = (leaf_count % distinct_roots) * 4;
                    let target = u32::try_from(node_count + 16 + offset).unwrap();
                    assert!(target <= 0x00ff_ffff);
                    record.copy_from_slice(&target.to_be_bytes()[1..]);
                    leaf_count += 1;
                }
            }
            assert!(leaf_count >= ROOT_COUNT);

            // Each string has a 131,357-byte payload, and its header is valid
            // ASCII inside earlier strings. Nine scans exceed the allowance for
            // this data section, including all headers and the trailing payload.
            for _ in 0..ROOT_COUNT {
                bytes.extend_from_slice(&[0x5f, 0x01, 0x00, 0x00]);
            }
            bytes.resize(bytes.len() + 65_821 + 65_536, b'a');
            bytes.extend_from_slice(&source[original.pointer_base + original.data_section_len..]);
            Reader::from_source(bytes).unwrap()
        };

        // Repeated references to one root fit because verification caches it.
        make_reader(1).verify().unwrap();
        let reader = make_reader(ROOT_COUNT);
        let err = reader.verify().unwrap_err();
        // Overlapping roots share the allowance, so verification must fail.
        assert!(matches!(
            &err,
            MaxMindDbError::ResourceLimit { message, offset: Some(_), .. }
                if message == "exceeded maximum verification work"
        ));
        // Roots are visited in offset order, so the failing offset is stable.
        for _ in 0..4 {
            assert_eq!(reader.verify().unwrap_err().to_string(), err.to_string());
        }
    }

    #[test]
    fn test_from_source_reports_absolute_metadata_offset() {
        let original = open_test_reader("MaxMind-DB-test-ipv4-24.mmdb");
        let metadata_start = original.metadata_start;
        let mut bytes = original.buf.clone();
        let metadata_len = bytes.len() - metadata_start;
        let database_type = b"database_type";
        let key_start = bytes[metadata_start..]
            .windows(database_type.len())
            .position(|window| window == database_type)
            .map(|offset| metadata_start + offset)
            .expect("metadata should contain database_type");
        let value_start = key_start + database_type.len();
        let pointer = four_byte_pointer(metadata_len);
        bytes[value_start..value_start + pointer.len()].copy_from_slice(&pointer);

        let err = Reader::from_source(bytes).unwrap_err();
        assert!(matches!(
            err,
            MaxMindDbError::InvalidDatabase {
                offset: Some(offset),
                ..
            } if offset == metadata_start + metadata_len
        ));
    }

    #[test]
    fn test_rejects_data_pointer_to_metadata_marker() {
        let reader = open_test_reader("MaxMind-DB-test-ipv4-24.mmdb");
        assert_eq!(reader.metadata().record_size, 24);

        let pointer = reader.metadata().node_count as usize + 16 + reader.data_section_len;
        assert!(pointer <= 0x00ff_ffff);

        let mut bytes = reader.buf.clone();
        for record_start in [0, 3] {
            let record = &mut bytes[record_start..record_start + 3];
            record[0] = ((pointer >> 16) & 0xff) as u8;
            record[1] = ((pointer >> 8) & 0xff) as u8;
            record[2] = (pointer & 0xff) as u8;
        }

        let reader = Reader::from_source(bytes).unwrap();
        let err = reader.lookup("1.1.1.1".parse().unwrap()).unwrap_err();
        assert!(
            matches!(err, MaxMindDbError::InvalidDatabase { .. }),
            "Expected InvalidDatabase error for marker pointer, got {err:?}"
        );

        let result = reader.verify();
        assert!(
            matches!(result, Err(MaxMindDbError::InvalidDatabase { .. })),
            "Expected InvalidDatabase error for marker pointer during verify, got {result:?}"
        );
    }

    #[test]
    fn test_verify_rejects_truncated_scalar_value() {
        let reader = open_test_reader("MaxMind-DB-test-ipv4-24.mmdb");
        let lookup = reader.lookup("1.1.1.32".parse().unwrap()).unwrap();
        let data_offset = lookup.offset().expect("expected data offset");
        let mut bytes = reader.buf.clone();
        let record_start = reader.pointer_base + data_offset;
        let string_value = b"1.1.1.32";
        let relative_value_offset = bytes[record_start..]
            .windows(string_value.len())
            .position(|window| window == string_value)
            .expect("expected terminal string payload in fixture record");
        let string_ctrl_offset = record_start + relative_value_offset - 1;
        assert_eq!(
            bytes[string_ctrl_offset], 0x48,
            "unexpected string control byte in source fixture"
        );

        // Inflate the terminal string from length 8 to length 28 without adding
        // bytes, so verification must catch the truncated payload.
        bytes[string_ctrl_offset] = 0x5c;

        let reader = Reader::from_source(bytes).unwrap();
        let result = reader.verify();
        assert!(
            matches!(
                result,
                Err(MaxMindDbError::InvalidDatabase {
                    offset: Some(offset),
                    ..
                }) if offset == string_ctrl_offset + 1
            ),
            "Expected InvalidDatabase error for truncated scalar payload, got {:?}",
            result
        );
    }

    #[test]
    fn test_decode_rejects_truncated_ignored_scalar_value() {
        let reader = open_test_reader("MaxMind-DB-test-ipv4-24.mmdb");
        let lookup = reader.lookup("1.1.1.32".parse().unwrap()).unwrap();
        let data_offset = lookup.offset().expect("expected data offset");
        let mut bytes = reader.buf.clone();
        let record_start = reader.pointer_base + data_offset;
        let string_value = b"1.1.1.32";
        let relative_value_offset = bytes[record_start..]
            .windows(string_value.len())
            .position(|window| window == string_value)
            .expect("expected terminal string payload in fixture record");
        let string_ctrl_offset = record_start + relative_value_offset - 1;
        assert_eq!(
            bytes[string_ctrl_offset], 0x48,
            "unexpected string control byte in source fixture"
        );

        // Inflate the terminal string from length 8 to length 28 without adding
        // bytes. Decoding into a struct with no fields forces serde to skip the
        // corrupt value as unknown data.
        bytes[string_ctrl_offset] = 0x5c;

        #[derive(Deserialize, Debug)]
        struct Empty {}

        let reader = Reader::from_source(bytes).unwrap();
        let lookup = reader.lookup("1.1.1.32".parse().unwrap()).unwrap();
        let err = lookup.decode::<Empty>().unwrap_err();

        assert!(matches!(
            err,
            MaxMindDbError::InvalidDatabase {
                offset: Some(offset),
                ..
            } if offset == string_ctrl_offset + 1
        ));

        let err = lookup
            .decode_path::<String>(&[PathElement::Key("ip")])
            .unwrap_err();
        assert!(matches!(
            err,
            MaxMindDbError::InvalidDatabase {
                offset: Some(offset),
                ..
            } if offset == string_ctrl_offset + 1
        ));
    }

    #[test]
    fn test_network_iteration_rejects_internal_node_cycle() {
        let mut reader = open_test_reader("MaxMind-DB-test-ipv4-24.mmdb");

        // Make both branches of the root node point back to the root. Opening the
        // original database already populated all layout invariants, so this
        // isolates iterator behavior on a corrupt tree without building a fixture.
        reader.buf[..6].fill(0);

        for options in [
            WithinOptions::default(),
            WithinOptions::default().include_networks_without_data(),
        ] {
            let mut networks = reader.networks(options).unwrap();
            let err = networks
                .next()
                .expect("cyclic tree should yield an error")
                .unwrap_err();
            assert!(matches!(err, MaxMindDbError::InvalidDatabase { .. }));
            assert!(err.to_string().contains("address bit length"));
            // The cycle repeats for every remaining network, so iteration
            // must end after one error rather than run 2^32 times.
            assert!(networks.next().is_none());
        }
    }

    #[test]
    fn test_network_iteration_ends_at_first_cycle_error() {
        for &bits in TEST_RECORD_SIZES {
            let name = format!("MaxMind-DB-test-ipv4-{bits}.mmdb");
            let original = open_test_reader(&name);

            // Move the root's original 0 branch to its 1 branch and make the
            // 0 branch loop. 129.1.1.1 then reaches 1.1.1.1's record, but
            // iteration walks the 0 branch first and must stop at its error
            // instead of returning the valid 1 branch.
            let left = original.read_node(0, 0);
            let mut bytes = original.buf.clone();
            write_record(&mut bytes, bits, 0, 0, 0);
            write_record(&mut bytes, bits, 0, 1, left);
            let reader = Reader::from_source(bytes.as_slice()).unwrap();
            assert!(reader
                .lookup("129.1.1.1".parse().unwrap())
                .unwrap()
                .has_data());

            let mut networks = reader.networks(Default::default()).unwrap();
            let err = networks.next().unwrap().unwrap_err();
            assert!(err.to_string().contains("address bit length"), "{err}");
            assert!(networks.next().is_none(), "{name}");
        }
    }

    #[test]
    fn test_lookup_rejects_internal_node_cycle() {
        for &bits in TEST_RECORD_SIZES {
            for family in ["ipv4", "ipv6", "mixed"] {
                let name = format!("MaxMind-DB-test-{family}-{bits}.mmdb");
                let original = open_test_reader(&name);
                let addresses: &[&str] = if family == "ipv4" {
                    &["0.0.0.0", "1.1.1.1", "255.255.255.255"]
                } else {
                    &["0.0.0.0", "1.1.1.1", "::", "::1:ffff:ffff", "ffff::"]
                };

                // Point both records of the root back at the root, so every
                // walk uses all address bits without leaving node 0.
                let mut bytes = original.buf.clone();
                write_record(&mut bytes, bits, 0, 0, 0);
                write_record(&mut bytes, bits, 0, 1, 0);
                let indexed = Reader::from_source(bytes.as_slice()).unwrap();
                let direct = Reader::from_source(bytes.as_slice())
                    .unwrap()
                    .without_lookup_index();
                for reader in [&indexed, &direct] {
                    for address in addresses {
                        let err = reader.lookup(address.parse().unwrap()).unwrap_err();
                        assert!(
                            matches!(err, MaxMindDbError::InvalidDatabase { .. }),
                            "{name} {address}: {err}"
                        );
                        assert!(
                            err.to_string().contains("address bit length"),
                            "{name} {address}: {err}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn test_lookup_rejects_one_sided_cycle_and_keeps_other_side() {
        for &bits in TEST_RECORD_SIZES {
            let name = format!("MaxMind-DB-test-ipv4-{bits}.mmdb");
            let original = open_test_reader(&name);

            // Move the root's original 0 branch to its 1 branch and make only
            // the 0 branch loop. 0.0.0.0 follows the loop for all 32 bits, so
            // it must fail; 129.1.1.1 takes the 1 branch first and must still
            // reach the record that 1.1.1.1 had.
            let left = original.read_node(0, 0);
            let mut bytes = original.buf.clone();
            write_record(&mut bytes, bits, 0, 0, 0);
            write_record(&mut bytes, bits, 0, 1, left);
            let before = original.lookup("1.1.1.1".parse().unwrap()).unwrap();
            assert!(before.has_data(), "{name}");
            for reader in [
                Reader::from_source(bytes.as_slice()).unwrap(),
                Reader::from_source(bytes.as_slice())
                    .unwrap()
                    .without_lookup_index(),
            ] {
                let err = reader.lookup("0.0.0.0".parse().unwrap()).unwrap_err();
                assert!(err.to_string().contains("address bit length"), "{err}");

                let after = reader.lookup("129.1.1.1".parse().unwrap()).unwrap();
                assert!(after.has_data(), "{name}");
                assert_eq!(after.offset(), before.offset(), "{name}");
                assert_eq!(
                    after.network().unwrap().prefix(),
                    before.network().unwrap().prefix(),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn test_verify_enforces_depth_through_shared_targets() {
        let original = open_test_reader("MaxMind-DB-test-ipv4-24.mmdb");
        let source = &original.buf;
        assert_eq!(original.metadata().record_size, 24);
        let node_count = original.metadata().node_count as usize;

        // One-element arrays, each holding a pointer to the next, ending in a
        // false boolean. Each link adds two skip-depth levels. Links are laid
        // out last first, so the middle link has a lower offset than the first
        // and roots visited in offset order verify the middle link first.
        let make_reader = |links: usize| {
            let mut data = vec![0x00, 0x07];
            let mut offsets = Vec::with_capacity(links);
            for _ in 0..links {
                let target = offsets.last().copied().unwrap_or(0);
                offsets.push(data.len());
                assert!(target < 2048);
                data.extend_from_slice(&[0x01, 0x04, 0x20 | (target >> 8) as u8, target as u8]);
            }
            let first = *offsets.last().unwrap();
            let middle = offsets[links / 2];
            assert!(middle < first);

            let mut bytes = source[..original.pointer_base].to_vec();
            let mut leaf_count = 0;
            for record in bytes[..node_count * 6].as_chunks_mut::<3>().0 {
                let pointer = u32::from_be_bytes([0, record[0], record[1], record[2]]) as usize;
                if pointer >= node_count {
                    // Alternate both empty and data leaves between the roots.
                    let root = if leaf_count % 2 == 0 { first } else { middle };
                    let target = u32::try_from(node_count + 16 + root).unwrap();
                    record.copy_from_slice(&target.to_be_bytes()[1..]);
                    leaf_count += 1;
                }
            }
            assert!(leaf_count >= 2);
            bytes.extend_from_slice(&data);
            bytes.extend_from_slice(&source[original.pointer_base + original.data_section_len..]);
            Reader::from_source(bytes).unwrap()
        };

        // 64 links are 128 levels deep, which is the limit.
        make_reader(64).verify().unwrap();

        // 80 links are 160 levels deep. Before verification rechecked the
        // depth of cached targets, this passed or failed depending on which
        // root was verified first.
        let reader = make_reader(80);
        let first_err = reader.verify().unwrap_err();
        assert!(matches!(
            first_err,
            MaxMindDbError::InvalidDatabase {
                offset: Some(_),
                ..
            }
        ));
        assert!(first_err
            .to_string()
            .contains("exceeded maximum data structure depth"));
        // Roots are visited in a fixed order, so every call reports the same
        // error at the same offset.
        for _ in 0..8 {
            assert_eq!(
                reader.verify().unwrap_err().to_string(),
                first_err.to_string()
            );
        }
    }

    #[test]
    fn test_verify_follows_and_rejects_invalid_data_pointers() {
        let mut reader = open_test_reader("MaxMind-DB-test-ipv4-24.mmdb");
        // Other records' keys point into the 1.1.1.1 record, so use a record
        // nothing else references.
        let data_offset = reader
            .lookup("1.1.1.2".parse().unwrap())
            .unwrap()
            .offset()
            .unwrap();
        let record_start = reader.pointer_base + data_offset;

        // Replace the record with a four-byte data pointer to u32::MAX, which is
        // outside this database's data section.
        reader.buf[record_start..record_start + 5].copy_from_slice(&[0x38, 0xff, 0xff, 0xff, 0xff]);

        let err = reader.verify().unwrap_err();
        assert!(matches!(err, MaxMindDbError::InvalidDatabase { .. }));
        assert!(err.to_string().contains("unexpected end of buffer"));
    }

    #[test]
    fn test_verify_rejects_non_string_map_key() {
        let mut reader = open_test_reader("MaxMind-DB-test-ipv4-24.mmdb");
        let ip = "1.1.1.1".parse().unwrap();
        let data_offset = reader.lookup(ip).unwrap().offset().unwrap();
        let record_start = reader.pointer_base + data_offset;
        // The record is {"ip": "1.1.1.1"}. Retag the inline "ip" key as a
        // two-byte uint32, keeping the record's length. Other records point
        // to this key, so either the inline key or a pointer to it fails.
        assert_eq!(
            &reader.buf[record_start..record_start + 4],
            &[0xe1, 0x42, b'i', b'p']
        );
        reader.buf[record_start + 1] = 0xc2;

        let err = reader.verify().unwrap_err();
        assert!(matches!(err, MaxMindDbError::InvalidDatabase { .. }));
        assert!(
            err.to_string()
                .contains("expected string map key, got type 6"),
            "unexpected error: {err}"
        );
        // Path decoding rejects the same key.
        assert!(reader
            .lookup(ip)
            .unwrap()
            .decode_path::<String>(&[PathElement::Key("ip")])
            .is_err());
    }

    #[test]
    fn test_verify_rejects_pointer_chain() {
        let mut reader = open_test_reader("MaxMind-DB-test-ipv4-24.mmdb");
        let ip = "1.1.1.2".parse().unwrap();
        let data_offset = reader.lookup(ip).unwrap().offset().unwrap();
        let record_start = reader.pointer_base + data_offset;
        // The record is {"ip": "1.1.1.2"} with its key behind a pointer, and
        // nothing else points into it. Point the value at that key pointer
        // instead of the inline string. The rest of the old string stays as
        // unreferenced bytes, which verification ignores.
        assert_eq!(
            &reader.buf[record_start..record_start + 4],
            &[0xe1, 0x20, 0x01, 0x47]
        );
        let key_pointer = data_offset + 1;
        assert!(key_pointer < 2048);
        reader.buf[record_start + 3] = 0x20 | (key_pointer >> 8) as u8;
        reader.buf[record_start + 4] = key_pointer as u8;

        let err = reader.verify().unwrap_err();
        assert!(matches!(err, MaxMindDbError::InvalidDatabase { .. }));
        assert!(
            err.to_string()
                .contains("pointer points to another pointer"),
            "unexpected error: {err}"
        );
        // Typed decoding rejects the same value.
        assert!(reader
            .lookup(ip)
            .unwrap()
            .decode_path::<String>(&[PathElement::Key("ip")])
            .is_err());
    }

    #[test]
    fn test_decode_path_navigation_shares_logical_value_budget_across_hops() {
        let mut reader = open_test_reader("MaxMind-DB-test-ipv4-24.mmdb");
        let ip = "1.1.1.1".parse().unwrap();
        let data_offset = reader.lookup(ip).unwrap().offset().unwrap();
        let record_start = reader.pointer_base + data_offset;

        // Replace the record with two nested arrays that each declare 32,768
        // children. Either declaration fits independently, but their cumulative
        // reservations plus the top-level value exceed the 65,536-value budget by
        // one. The second header is reached through a real, nonempty path.
        let array_header = [0x1e, 0x04, 0x7e, 0xe3];
        reader.buf[record_start..record_start + 4].copy_from_slice(&array_header);
        reader.buf[record_start + 4..record_start + 8].copy_from_slice(&array_header);

        let err = reader
            .lookup(ip)
            .unwrap()
            .decode_path::<u16>(&[PathElement::Index(0), PathElement::Index(0)])
            .unwrap_err();

        assert!(
            matches!(
                &err,
                MaxMindDbError::ResourceLimit {
                    message,
                    path: Some(path),
                    ..
                } if message.contains("maximum number of data structure values")
                    && path == "/0/0"
            ),
            "unexpected cumulative decode_path result: {err}"
        );
    }

    #[test]
    fn test_lookup_network_uses_measured_ipv4_subtree_depth() {
        let mut reader = open_test_reader("MaxMind-DB-test-ipv6-32.mmdb");
        assert_eq!(reader.metadata().ip_version, 6);

        // Simulate a valid IPv6 database whose IPv4 subtree starts somewhere
        // other than bit 96. Using a shallow subtree depth keeps the combined
        // prefix length <= 32, which would be ambiguous without an explicit
        // Lookup vs Iter source flag.
        reader.ipv4_start_bit_depth = 16;

        let result = reader.lookup("1.1.1.1".parse().unwrap()).unwrap();
        assert_eq!(result.network().unwrap().to_string(), "1.0.0.0/8");
    }

    #[test]
    fn test_network_iteration_limits_shared_nodes_with_data() {
        for &bits in TEST_RECORD_SIZES {
            let name = format!("MaxMind-DB-test-ipv4-{bits}.mmdb");
            let original = open_test_reader(&name);
            let record = original.node_count + DATA_SECTION_SEPARATOR_SIZE;
            let reader = shared_node_reader(&original, 32, record);

            for options in [
                WithinOptions::default(),
                WithinOptions::default().include_aliased_networks(),
            ] {
                let mut networks = reader.networks(options).unwrap();
                let err = networks
                    .by_ref()
                    .take(max_node_visits(reader.node_count) as usize + 2)
                    .find_map(Result::err)
                    .expect("shared nodes should yield an error");
                assert_too_many_visits(&err);
                assert!(networks.next().is_none(), "{name}");
            }
            assert_too_many_visits(
                &reader
                    .within("0.0.0.0/1".parse().unwrap(), Default::default())
                    .unwrap()
                    .take(max_node_visits(reader.node_count) as usize + 2)
                    .find_map(Result::err)
                    .expect("shared nodes should yield an error"),
            );
        }
    }

    #[test]
    fn test_network_iteration_limits_shared_nodes_without_data() {
        for &bits in TEST_RECORD_SIZES {
            let name = format!("MaxMind-DB-test-ipv4-{bits}.mmdb");
            let original = open_test_reader(&name);
            let reader = shared_node_reader(&original, 21, original.node_count);

            // No network has data, so the first call must return the error.
            let mut networks = reader.networks(Default::default()).unwrap();
            assert_too_many_visits(&networks.next().unwrap().unwrap_err());
            assert!(networks.next().is_none(), "{name}");
        }
    }

    #[test]
    fn test_network_iteration_limits_shared_ipv4_aliases() {
        for &bits in TEST_RECORD_SIZES {
            let name = format!("MaxMind-DB-test-mixed-{bits}.mmdb");
            let original = open_test_reader(&name);
            let empty = original.node_count;
            // 20 shared nodes above the IPv4 root give 2^20 paths to it, so
            // iteration skips all but one of them as aliases without returning
            // a network.
            let mut bytes = shared_node_reader(&original, 97, empty).buf;
            for node in 0..76 {
                write_record(&mut bytes, bits, node, 1, empty);
            }
            let reader = Reader::from_source(bytes).unwrap();
            assert_eq!(reader.ipv4_start, 96, "{name}");

            let mut networks = reader.networks(Default::default()).unwrap();
            assert_too_many_visits(&networks.next().unwrap().unwrap_err());
            assert!(networks.next().is_none(), "{name}");
        }
    }

    #[test]
    fn test_network_iteration_accepts_exactly_the_visit_limit() {
        for (node_count, limit) in VISIT_LIMITS {
            // No network has data, so iteration within the limit is empty.
            let reader = exact_visits_reader(node_count, limit);
            assert!(reader
                .networks(Default::default())
                .unwrap()
                .next()
                .is_none());

            let reader = exact_visits_reader(node_count, limit + 1);
            let mut networks = reader.networks(Default::default()).unwrap();
            assert_too_many_visits(&networks.next().unwrap().unwrap_err());
            assert!(networks.next().is_none());
        }
    }

    #[test]
    fn test_network_iteration_limit_grows_with_node_count() {
        let options = WithinOptions::default().include_networks_without_data();
        let reader = many_visits_reader();
        let networks = reader.networks(options).unwrap();
        assert_eq!(networks.map(Result::unwrap).count(), 1 << 21);
    }

    #[test]
    fn test_next_with_budget_matches_next() {
        let options = [
            WithinOptions::default(),
            WithinOptions::default().include_aliased_networks(),
            WithinOptions::default().include_networks_without_data(),
            WithinOptions::default().skip_empty_values(),
            WithinOptions::default()
                .include_aliased_networks()
                .include_networks_without_data()
                .skip_empty_values(),
        ];
        for (name, cidr) in [
            ("GeoIP2-City-Test.mmdb", "89.160.20.0/24"),
            ("GeoIP2-City-Test.mmdb", "2001::/16"),
            // Most records in this database are empty maps.
            ("GeoIP2-Anonymous-IP-Test.mmdb", "0.0.0.0/0"),
            ("MaxMind-DB-test-ipv4-24.mmdb", "1.1.1.0/28"),
            ("MaxMind-DB-test-mixed-28.mmdb", "::/64"),
            ("MaxMind-DB-test-ipv6-32.mmdb", "::1:ffff:ffff/128"),
        ] {
            let reader = open_test_reader(name);
            for options in options {
                let networks = || reader.networks(options).unwrap();
                assert!(networks().next().is_some(), "{name}");
                assert_budget_matches_next(networks);
                assert_budget_matches_next(|| {
                    reader.within(cidr.parse().unwrap(), options).unwrap()
                });
            }
        }
    }

    #[test]
    fn test_next_with_budget_matches_next_for_errors() {
        let ipv4 = open_test_reader("MaxMind-DB-test-ipv4-24.mmdb");
        let record = ipv4.node_count + DATA_SECTION_SEPARATOR_SIZE;

        // The iterator continues after an invalid record, but ends after the
        // cycle.
        let mut bytes = ipv4.buf.clone();
        write_record(&mut bytes, 24, 0, 0, record + ipv4.data_section_len);
        write_record(&mut bytes, 24, 0, 1, 1);
        write_record(&mut bytes, 24, 1, 0, record);
        write_record(&mut bytes, 24, 1, 1, 1);
        let reader = Reader::from_source(bytes).unwrap();
        let networks = || reader.networks(Default::default()).unwrap();
        assert!(networks().next().unwrap().is_err());
        assert!(networks().nth(1).unwrap().is_ok());
        assert!(networks().last().unwrap().is_err());
        assert_budget_matches_next(networks);

        // This reaches the limit on visits after many networks.
        let reader = shared_node_reader(&ipv4, 32, record);
        let networks = || reader.networks(Default::default()).unwrap();
        assert_too_many_visits(&networks().last().unwrap().unwrap_err());
        assert_budget_matches_next(networks);
    }

    #[test]
    fn test_next_with_budget_pauses_within_one_step() {
        // No network has data, so all visits belong to one step.
        let visits = 10_000;
        let reader = exact_visits_reader(8_191, visits);
        for budget in [0, 1, 7, 1_000, visits as u64 + 1] {
            let mut networks = reader.networks(Default::default()).unwrap();
            let mut pauses = 0;
            loop {
                match networks.next_with_budget(budget).unwrap() {
                    WithinStep::Item(lookup) => panic!("{budget}: {lookup:?}"),
                    WithinStep::Paused => pauses += 1,
                    WithinStep::Done => break,
                }
            }
            assert_eq!(pauses, visits as u64 / budget.max(1), "{budget}");
            assert!(networks.next().is_none());
        }

        // The pauses do not reset the limit on visits.
        let (node_count, limit) = VISIT_LIMITS[0];
        for (visits, ends_with_error) in [(limit, false), (limit + 1, true)] {
            let reader = exact_visits_reader(node_count, visits);
            let mut networks = reader.networks(Default::default()).unwrap();
            let item = finish_step(&mut networks, 1_000);
            assert_eq!(item.is_some(), ends_with_error);
            if let Some(result) = item {
                assert_too_many_visits(&result.unwrap_err());
            }
            assert!(matches!(networks.next_with_budget(1), Ok(WithinStep::Done)));
        }
    }

    // The errors match for these trees. They can differ for other trees that
    // break both limits. See `SearchTreeWalk::visit()`.
    #[test]
    fn test_verify_agrees_with_aliased_iteration() {
        for &bits in TEST_RECORD_SIZES {
            let ipv4 = open_test_reader(&format!("MaxMind-DB-test-ipv4-{bits}.mmdb"));
            let ipv6 = open_test_reader(&format!("MaxMind-DB-test-mixed-{bits}.mmdb"));
            let ipv4_record = ipv4.node_count + DATA_SECTION_SEPARATOR_SIZE;
            let invalid = ipv4_record + ipv4.data_section_len;
            for (name, reader) in [
                ("IPv4", shared_node_reader(&ipv4, 20, ipv4_record)),
                ("IPv4 visits", shared_node_reader(&ipv4, 21, ipv4_record)),
                ("IPv4 invalid", shared_node_reader(&ipv4, 10, invalid)),
                ("IPv6 aliases", shared_alias_reader(&ipv6, bits, 5)),
                ("IPv6 alias visits", shared_alias_reader(&ipv6, bits, 6)),
                ("IPv6 alias depth", deep_alias_reader(&ipv6, bits)),
                ("IPv6 both limits", both_limits_reader(&ipv6, bits)),
            ] {
                let options = WithinOptions::default().include_aliased_networks();
                let expected = reader.networks(options).unwrap().find_map(Result::err);
                assert_eq!(
                    reader.verify().err().map(|err| err.to_string()),
                    expected.map(|err| err.to_string()),
                    "{name} {bits}"
                );
            }
        }
    }

    #[test]
    fn test_verify_reads_each_node_once() {
        for &bits in TEST_RECORD_SIZES {
            let name = format!("MaxMind-DB-test-ipv4-{bits}.mmdb");
            let original = open_test_reader(&name);
            let record = original.node_count + DATA_SECTION_SEPARATOR_SIZE;
            // 15 levels need 2^15 - 1 visits, so every number fits in a u16.
            let reader = shared_node_reader(&original, 15, record);
            let walk = SearchTreeWalk::run(&reader).unwrap();
            assert_eq!(walk.nodes_read, 15, "{name}");
            let visits = max_node_visits(reader.node_count) - walk.remaining_visits;
            assert_eq!(visits, (1 << 15) - 1, "{name}");
            assert_eq!(walk.offsets.iter().collect::<Vec<_>>(), [0], "{name}");

            // 19 levels need 2^19 - 1 visits. The numbers for the first 4
            // nodes are at least `u16::MAX`, so the walk reads them for each
            // path: 1 + 2 + 4 + 8 times. It reads the other 15 nodes once.
            let reader = shared_node_reader(&original, 19, record);
            let walk = SearchTreeWalk::run(&reader).unwrap();
            assert_eq!(walk.nodes_read, 15 + 15, "{name}");
            let visits = max_node_visits(reader.node_count) - walk.remaining_visits;
            assert_eq!(visits, (1 << 19) - 1, "{name}");
        }
    }

    #[test]
    fn test_verify_accepts_shared_subtrees() {
        for &bits in TEST_RECORD_SIZES {
            let name = format!("MaxMind-DB-test-ipv4-{bits}.mmdb");
            let original = open_test_reader(&name);
            let record = original.node_count + DATA_SECTION_SEPARATOR_SIZE;
            // A writer that stores identical subtrees once can write every
            // /16 with the same record as 16 nodes.
            let reader = shared_node_reader(&original, 16, record);
            reader.verify().unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }

    #[test]
    fn test_verify_limits_shared_nodes() {
        for &bits in TEST_RECORD_SIZES {
            let ipv4 = open_test_reader(&format!("MaxMind-DB-test-ipv4-{bits}.mmdb"));
            let ipv6 = open_test_reader(&format!("MaxMind-DB-test-mixed-{bits}.mmdb"));
            let ipv4_record = ipv4.node_count + DATA_SECTION_SEPARATOR_SIZE;
            for (name, reader) in [
                ("data", shared_node_reader(&ipv4, 21, ipv4_record)),
                ("no data", shared_node_reader(&ipv4, 21, ipv4.node_count)),
                ("aliases", shared_alias_reader(&ipv6, bits, 6)),
                ("aliases and depth", both_limits_reader(&ipv6, bits)),
            ] {
                let err = reader.verify().expect_err(name);
                assert_too_many_visits(&err);
            }
            // 20 levels need 2^20 - 1 visits, which is within the limit.
            for reader in [
                shared_node_reader(&ipv4, 20, ipv4_record),
                shared_alias_reader(&ipv6, bits, 5),
            ] {
                reader.verify().unwrap();
            }
        }
    }

    #[test]
    fn test_verify_accepts_exactly_the_visit_limit() {
        for (node_count, limit) in VISIT_LIMITS {
            exact_visits_reader(node_count, limit).verify().unwrap();
            let err = exact_visits_reader(node_count, limit + 1)
                .verify()
                .unwrap_err();
            assert_too_many_visits(&err);
        }
    }

    #[test]
    fn test_verify_limit_grows_with_node_count() {
        let reader = many_visits_reader();
        let walk = SearchTreeWalk::run(&reader).unwrap();
        let visits = max_node_visits(reader.node_count) - walk.remaining_visits;
        assert!(visits > 1 << 20, "{visits}");
    }

    #[test]
    fn test_verify_checks_depth_under_ipv4_aliases() {
        for &bits in TEST_RECORD_SIZES {
            let name = format!("MaxMind-DB-test-mixed-{bits}.mmdb");
            let reader = deep_alias_reader(&open_test_reader(&name), bits);
            let err = reader.verify().unwrap_err();
            assert!(err.to_string().contains("address bit length"), "{err}");
        }
    }

    #[test]
    fn test_max_node_visits_does_not_depend_on_pointer_width() {
        // A 32-bit usize cannot hold this number.
        assert_eq!(max_node_visits(33_554_527), 4_294_979_456);
    }

    #[test]
    fn test_verify_reports_failed_allocation() {
        let err = try_zeroed::<u16>(usize::MAX).unwrap_err();
        assert!(matches!(err, MaxMindDbError::ResourceLimit { .. }), "{err}");
        assert!(err.to_string().contains("cannot allocate memory"), "{err}");
        assert_eq!(try_zeroed::<u8>(3).unwrap(), [0; 3]);
    }

    #[test]
    fn test_verify_rejects_record_offsets_outside_data_section() {
        for &bits in TEST_RECORD_SIZES {
            let name = format!("MaxMind-DB-test-ipv4-{bits}.mmdb");
            let original = open_test_reader(&name);
            let end = original.node_count + DATA_SECTION_SEPARATOR_SIZE + original.data_section_len;
            let largest = ((1_u64 << bits) - 1) as usize;
            for record in [original.node_count + 1, end, end + 64, largest] {
                let reader = shared_node_reader(&original, 1, record);
                let err = reader.verify().unwrap_err();
                assert!(err.to_string().contains("invalid location"), "{err}");
            }
        }
    }

    #[test]
    fn test_record_offsets_cover_only_addressable_data() {
        let mut reader = open_test_reader("MaxMind-DB-test-ipv4-24.mmdb");
        let used = reader.data_section_len.div_ceil(64);
        assert_eq!(
            RecordOffsets::for_reader(&reader).unwrap().words.len(),
            used
        );

        reader.data_section_len = 1 << 28;
        let first_record = reader.node_count + DATA_SECTION_SEPARATOR_SIZE;
        let addressable = (1_usize << 24) - first_record;
        let mut offsets = RecordOffsets::for_reader(&reader).unwrap();
        assert_eq!(offsets.words.len(), addressable.div_ceil(64));
        offsets.insert(addressable - 1);
    }

    #[test]
    fn test_record_offsets_are_distinct_and_sorted() {
        let mut offsets = RecordOffsets::new(130).unwrap();
        for offset in [129, 64, 0, 63, 64, 128] {
            offsets.insert(offset);
        }
        assert_eq!(offsets.len(), 5);
        assert_eq!(offsets.iter().collect::<Vec<_>>(), [0, 63, 64, 128, 129]);
        assert_eq!(RecordOffsets::new(0).unwrap().iter().count(), 0);
    }

    fn open_test_reader(name: &str) -> Reader<Vec<u8>> {
        Reader::open_readfile(format!("test-data/test-data/{name}"))
            .unwrap_or_else(|e| panic!("failed to open test database '{name}': {e}"))
    }

    /// Returns the node at `depth` on the all-zero path, if the path reaches it.
    fn zero_path_node(reader: &Reader<Vec<u8>>, depth: usize) -> Option<usize> {
        let mut node = 0;
        for _ in 0..depth {
            node = reader.read_node(node, 0);
            if node >= reader.metadata().node_count as usize {
                return None;
            }
        }
        Some(node)
    }

    /// Copies a database and links its first `depth` nodes into a chain. Both
    /// records of each node point to the next node, and both records of the
    /// last node hold `leaf`. Depth `n` is reached by `2^n` paths.
    fn shared_node_reader(
        original: &Reader<Vec<u8>>,
        depth: usize,
        leaf: usize,
    ) -> Reader<Vec<u8>> {
        let mut bytes = original.buf.clone();
        for node in 0..depth {
            let value = if node + 1 == depth { leaf } else { node + 1 };
            for side in 0..2 {
                write_record(&mut bytes, original.record_size as usize, node, side, value);
            }
        }
        Reader::from_source(bytes).unwrap()
    }

    /// Copies an IPv4 database with 24-bit records and replaces its search
    /// tree with `node_count` zeroed nodes.
    fn resize_tree(original: &Reader<Vec<u8>>, node_count: usize) -> Reader<Vec<u8>> {
        let mut bytes = vec![0; node_count * original.node_byte_size];
        bytes.extend_from_slice(&original.buf[original.node_count * original.node_byte_size..]);

        // Replace the one-byte count with a four-byte count.
        let key = b"node_count";
        let value = memchr::memmem::rfind(&bytes, key).unwrap() + key.len();
        assert_eq!(bytes[value], 0xc1);
        let count = u32::try_from(node_count).unwrap().to_be_bytes();
        bytes.splice(value..value + 2, [&[0xc4][..], &count].concat());
        Reader::from_source(bytes).unwrap()
    }

    /// Node counts just below and above the count where the limit starts to
    /// grow, with the number of visits that each allows.
    const VISIT_LIMITS: [(usize, usize); 2] = [(8_191, 1 << 20), (8_193, 128 * 8_193)];

    /// Returns an IPv4 database without records for which a walk of all paths
    /// needs exactly `visits` visits.
    fn exact_visits_reader(node_count: usize, visits: usize) -> Reader<Vec<u8>> {
        let original = open_test_reader("MaxMind-DB-test-ipv4-24.mmdb");
        let mut bytes = resize_tree(&original, node_count).buf;
        let mut node = 0;
        let mut rest = visits;
        while rest > 0 {
            // A node adds one visit. An odd number leaves an even rest, which
            // both records can share.
            let shared = rest % 2 == 1;
            rest = if shared { rest / 2 } else { rest - 1 };
            let child = if rest == 0 { node_count } else { node + 1 };
            write_record(&mut bytes, 24, node, 0, child);
            let right = if shared { child } else { node_count };
            write_record(&mut bytes, 24, node, 1, right);
            node += 1;
        }
        Reader::from_source(bytes).unwrap()
    }

    /// Returns a database with 64 paths through 6 shared nodes to a full
    /// subtree of 15 levels. A walk needs more visits than the minimum limit,
    /// but fewer than 128 for each node.
    fn many_visits_reader() -> Reader<Vec<u8>> {
        let shared = 6;
        let node_count = shared + (1 << 15) - 1;
        let original = resize_tree(
            &open_test_reader("MaxMind-DB-test-ipv4-24.mmdb"),
            node_count,
        );
        let mut bytes = shared_node_reader(&original, shared, shared).buf;
        for node in shared..node_count {
            for side in 0..2 {
                let child = shared + 2 * (node - shared) + 1 + side;
                write_record(&mut bytes, 24, node, side, child.min(node_count));
            }
        }
        Reader::from_source(bytes).unwrap()
    }

    /// Copies an IPv6 database and adds 14 shared nodes above the IPv4 root,
    /// which give 2^14 paths to it. The IPv4 subtree has `2^levels` networks.
    fn shared_alias_reader(
        original: &Reader<Vec<u8>>,
        bits: usize,
        levels: usize,
    ) -> Reader<Vec<u8>> {
        let record = original.node_count + DATA_SECTION_SEPARATOR_SIZE;
        let mut bytes = shared_node_reader(original, 96 + levels, record).buf;
        for node in 0..82 {
            write_record(&mut bytes, bits, node, 1, original.node_count);
        }
        Reader::from_source(bytes).unwrap()
    }

    /// Copies an IPv6 database and gives it an IPv4 subtree with 32 levels. An
    /// alias at depth 97 leaves only 31 address bits for it.
    fn deep_alias_reader(original: &Reader<Vec<u8>>, bits: usize) -> Reader<Vec<u8>> {
        let empty = original.node_count;
        let record = empty + DATA_SECTION_SEPARATOR_SIZE;
        let mut bytes = shared_node_reader(original, 128, record).buf;
        for node in 0..128 {
            write_record(&mut bytes, bits, node, 1, empty);
        }
        write_record(&mut bytes, bits, 95, 1, 128);
        write_record(&mut bytes, bits, 128, 0, 96);
        write_record(&mut bytes, bits, 128, 1, empty);
        Reader::from_source(bytes).unwrap()
    }

    /// Copies an IPv6 database and makes it exceed both limits with aliases.
    /// Iteration reaches the limit on visits first, because the aliases that
    /// are too deep are below the right branch of the root.
    fn both_limits_reader(original: &Reader<Vec<u8>>, bits: usize) -> Reader<Vec<u8>> {
        let empty = original.node_count;
        let record = empty + DATA_SECTION_SEPARATOR_SIZE;
        let mut bytes = shared_node_reader(original, 128, record).buf;
        for node in (0..82).chain(102..128) {
            write_record(&mut bytes, bits, node, 1, empty);
        }
        write_record(&mut bytes, bits, 0, 1, 128);
        write_record(&mut bytes, bits, 128, 0, 1);
        write_record(&mut bytes, bits, 128, 1, empty);
        Reader::from_source(bytes).unwrap()
    }

    /// Checks that budgeted iteration returns the same items as `next()`, also
    /// if the calls alternate, and that it stays at the end.
    fn assert_budget_matches_next<'a>(networks: impl Fn() -> Within<'a, Vec<u8>>) {
        let describe = |item: Result<LookupResult<'a, Vec<u8>>, MaxMindDbError>| {
            item.map(|lookup| (lookup.network().unwrap(), lookup.offset()))
                .map_err(|err| err.to_string())
        };
        for budget in [1, 2, u64::MAX] {
            for next_after_pause in [false, true] {
                let mut expected = networks();
                let mut actual = networks();
                for index in 0.. {
                    let item = if !next_after_pause {
                        finish_step(&mut actual, budget)
                    } else if index % 2 == 0 {
                        actual.next()
                    } else {
                        match actual.next_with_budget(budget) {
                            Ok(WithinStep::Item(lookup)) => Some(Ok(lookup)),
                            Ok(WithinStep::Paused) => actual.next(),
                            Ok(WithinStep::Done) => None,
                            Err(err) => Some(Err(err)),
                        }
                    };
                    let expected = expected.next().map(describe);
                    assert_eq!(item.map(describe), expected, "budget {budget}");
                    if expected.is_none() {
                        break;
                    }
                }
                assert!(finish_step(&mut actual, budget).is_none());
                assert!(actual.next().is_none());
            }
        }
    }

    /// Calls `next_with_budget()` until it returns an item or the end.
    fn finish_step<'a>(
        networks: &mut Within<'a, Vec<u8>>,
        budget: u64,
    ) -> Option<Result<LookupResult<'a, Vec<u8>>, MaxMindDbError>> {
        loop {
            match networks.next_with_budget(budget) {
                Ok(WithinStep::Item(lookup)) => return Some(Ok(lookup)),
                Ok(WithinStep::Paused) => {}
                Ok(WithinStep::Done) => return None,
                Err(err) => return Some(Err(err)),
            }
        }
    }

    fn assert_too_many_visits(err: &MaxMindDbError) {
        assert!(matches!(err, MaxMindDbError::ResourceLimit { .. }), "{err}");
        assert!(err.to_string().contains("visited too many"), "{err}");
    }

    fn write_record(bytes: &mut [u8], record_size: usize, node: usize, side: usize, value: usize) {
        let value = u32::try_from(value).unwrap().to_be_bytes();
        match record_size {
            24 => {
                let offset = node * 6 + side * 3;
                bytes[offset..offset + 3].copy_from_slice(&value[1..]);
            }
            28 => {
                // The middle byte holds the high nibble of each record.
                let offset = node * 7;
                let shared = offset + 3;
                if side == 0 {
                    bytes[offset..offset + 3].copy_from_slice(&value[1..]);
                    bytes[shared] = (bytes[shared] & 0x0f) | (value[0] << 4);
                } else {
                    bytes[shared + 1..shared + 4].copy_from_slice(&value[1..]);
                    bytes[shared] = (bytes[shared] & 0xf0) | (value[0] & 0x0f);
                }
            }
            32 => {
                let offset = node * 8 + side * 4;
                bytes[offset..offset + 4].copy_from_slice(&value);
            }
            _ => unreachable!("test record sizes are 24, 28, or 32"),
        }
    }

    fn four_byte_pointer(target: usize) -> [u8; 5] {
        let target = u32::try_from(target).expect("test pointer target must fit in four bytes");
        let bytes = target.to_be_bytes();
        [0x38, bytes[0], bytes[1], bytes[2], bytes[3]]
    }
}
