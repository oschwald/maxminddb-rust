//! Network iteration types.

use std::cmp::Ordering;
use std::net::{IpAddr, Ipv6Addr};

use crate::decoder;
use crate::error::MaxMindDbError;
use crate::reader::{search_tree_too_deep_error, too_many_visits_error, Reader};
use crate::result::{LookupResult, LookupSource, NetworkKind};

/// Selects which networks [`Reader::within()`] and [`Reader::networks()`]
/// return.
///
/// The default skips IPv4 aliases and networks without a record.
/// An empty map or array still counts as a record.
///
/// # Example
///
/// Include IPv4 aliases and skip empty maps and arrays.
///
/// ```
/// use maxminddb::WithinOptions;
///
/// let options = WithinOptions::default()
///     .include_aliased_networks()
///     .skip_empty_values();
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WithinOptions {
    /// Include IPv4 networks multiple times when accessed via IPv6 aliases.
    include_aliased_networks: bool,
    /// Include networks that have no associated data record.
    include_networks_without_data: bool,
    /// Skip networks whose data is an empty map or empty array.
    skip_empty_values: bool,
}

impl WithinOptions {
    /// Includes IPv6 aliases of the IPv4 subtree.
    ///
    /// In an IPv6 database, paths such as `::ffff:0:0/96` can lead to
    /// the same IPv4 subtree as `::/96`. Use this option to visit those
    /// networks again under their IPv6 prefixes.
    #[must_use]
    pub fn include_aliased_networks(mut self) -> Self {
        self.include_aliased_networks = true;
        self
    }

    /// Includes networks without a record.
    ///
    /// [`LookupResult::has_data()`] returns `false` for these networks.
    #[must_use]
    pub fn include_networks_without_data(mut self) -> Self {
        self.include_networks_without_data = true;
        self
    }

    /// Skips records whose top-level value is an empty map or array.
    /// For example, this skips `{}` and `[]` but keeps `{"subdivisions": []}`.
    ///
    /// This leaves [`include_networks_without_data()`](Self::include_networks_without_data)
    /// unchanged. A network without a record has no value to skip.
    #[must_use]
    pub fn skip_empty_values(mut self) -> Self {
        self.skip_empty_values = true;
        self
    }
}

#[derive(Debug)]
pub(crate) struct WithinNode {
    pub(crate) node: usize,
    pub(crate) ip_int: IpInt,
    pub(crate) prefix_len: usize,
}

/// Visits database networks in depth-first order.
///
/// [`Reader::within()`] and [`Reader::networks()`] return this iterator.
/// Each item is a [`LookupResult`] or an error. Use [`LookupResult::network()`]
/// to get the whole network and [`LookupResult::decode()`] to read its record.
/// See [`Reader::within()`] for how the reader handles IPv4 and IPv6 ranges.
///
/// If the iterator uses all address bits on a branch without reaching a
/// leaf, it yields one [`MaxMindDbError::InvalidDatabase`] error and ends.
/// This can happen when the branch contains a cycle.
///
/// Branches can share nodes, so a small database can hold more networks than
/// an iterator can visit. The iterator yields one
/// [`MaxMindDbError::ResourceLimit`] error and ends if it visits more than
/// 128 times the node count, or more than 1,048,576 nodes if that is larger.
/// This usually means that the database is corrupt, but a valid database in
/// which very many branches share nodes can also reach the limit.
/// The node count comes from the metadata, so it includes nodes that no
/// network uses.
///
/// The limit does not bound the time for one call to `next()`. A crafted file
/// of tens of megabytes can block for a long time before the next result.
/// Use [`next_with_budget()`](Self::next_with_budget) if the caller must check
/// for interrupts or yield during that time.
///
/// # Example
///
/// ```
/// use maxminddb::{Reader, geoip2};
///
/// let reader = Reader::open_readfile("test-data/test-data/GeoIP2-City-Test.mmdb").unwrap();
/// for result in reader.within("89.160.20.0/24".parse().unwrap(), Default::default()).unwrap() {
///     let lookup = result.unwrap();
///     if let Some(city) = lookup.decode::<geoip2::City>().unwrap() {
///         println!("{}: {:?}", lookup.network().unwrap(), city.city.names.english);
///     }
/// }
/// ```
#[derive(Debug)]
pub struct Within<'de, S: AsRef<[u8]>> {
    pub(crate) reader: &'de Reader<S>,
    pub(crate) node_count: usize,
    pub(crate) has_ipv4_subtree: bool,
    pub(crate) stack: Vec<WithinNode>,
    pub(crate) options: WithinOptions,
    /// Internal nodes the iterator can still visit before it reports an error.
    pub(crate) remaining_visits: u64,
}

/// The outcome of one call to [`Within::next_with_budget()`].
#[must_use]
pub enum WithinStep<'de, S: AsRef<[u8]>> {
    /// The next network.
    Item(LookupResult<'de, S>),
    /// The budget ran out before the iterator found the next network. Call
    /// again to continue from the same position.
    Paused,
    /// The iteration ended.
    Done,
}

// Implemented by hand for the same reason as on `LookupResult`: deriving them
// would add bounds on `S`.
impl<S: AsRef<[u8]>> Clone for WithinStep<'_, S> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S: AsRef<[u8]>> Copy for WithinStep<'_, S> {}

impl<S: AsRef<[u8]>> std::fmt::Debug for WithinStep<'_, S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Item(lookup) => f.debug_tuple("Item").field(lookup).finish(),
            Self::Paused => f.write_str("Paused"),
            Self::Done => f.write_str("Done"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IpInt {
    V4(u32),
    V6(u128),
}

impl IpInt {
    pub(crate) fn new(ip_addr: IpAddr) -> Self {
        match ip_addr {
            IpAddr::V4(v4) => IpInt::V4(v4.into()),
            IpAddr::V6(v6) => IpInt::V6(v6.into()),
        }
    }

    #[inline(always)]
    pub(crate) fn get_bit(&self, index: usize) -> bool {
        match self {
            IpInt::V4(ip) => (ip >> (31 - index)) & 1 == 1,
            IpInt::V6(ip) => (ip >> (127 - index)) & 1 == 1,
        }
    }

    #[inline(always)]
    pub(crate) fn set_bit(&mut self, index: usize) {
        match self {
            IpInt::V4(ip) => *ip |= 1 << (31 - index),
            IpInt::V6(ip) => *ip |= 1 << (127 - index),
        }
    }

    pub(crate) fn bit_count(&self) -> usize {
        match self {
            IpInt::V4(_) => 32,
            IpInt::V6(_) => 128,
        }
    }

    pub(crate) fn is_ipv4_in_ipv6(&self) -> bool {
        match self {
            IpInt::V4(_) => false,
            IpInt::V6(ip) => *ip <= 0xFFFFFFFF,
        }
    }
}

impl<'de, S: AsRef<[u8]>> Iterator for Within<'de, S> {
    type Item = Result<LookupResult<'de, S>, MaxMindDbError>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.advance(|| false)
    }
}

impl<'de, S: AsRef<[u8]>> Within<'de, S> {
    /// Like [`next()`](Iterator::next), but pauses when it has used `budget`.
    ///
    /// This method is for callers that must check for interrupts or yield
    /// while the iterator looks for the next network, such as a binding for
    /// another language. Other callers can use the iterator as usual.
    ///
    /// It returns [`WithinStep::Paused`] if the budget ran out before the next
    /// result. The iterator keeps its position. To continue, call this method
    /// or `next()` again.
    ///
    /// As with `next()`, some errors do not end the iteration, for example an
    /// invalid record. You can call this method again after an error. It
    /// returns [`WithinStep::Done`] if the error ended the iteration.
    ///
    /// The budget measures work, not time. One unit is about one search tree
    /// node, and the exact count can change between releases. Each call makes
    /// progress, and a budget of 0 counts as 1. The limit on all visits of the
    /// iterator still applies.
    ///
    /// Each call gets a new budget, and iteration over a normal database might
    /// never pause. Check after each result too, not only on a pause. With a
    /// crafted file, each result can use almost the whole budget.
    ///
    /// # Example
    ///
    /// ```
    /// use maxminddb::{Reader, WithinStep};
    ///
    /// # fn check_interrupts() -> Result<(), Box<dyn std::error::Error>> { Ok(()) }
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let reader = Reader::open_readfile("test-data/test-data/GeoIP2-City-Test.mmdb")?;
    /// let mut networks = reader.networks(Default::default())?;
    /// loop {
    ///     match networks.next_with_budget(1_000_000)? {
    ///         WithinStep::Item(lookup) => println!("{}", lookup.network()?),
    ///         WithinStep::Paused => {}
    ///         WithinStep::Done => break,
    ///     }
    ///     check_interrupts()?;
    /// }
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    pub fn next_with_budget(
        &mut self,
        mut budget: u64,
    ) -> Result<WithinStep<'de, S>, MaxMindDbError> {
        let mut paused = false;
        let item = self.advance(|| {
            budget = budget.saturating_sub(1);
            paused = budget == 0;
            paused
        });
        match item {
            Some(result) => result.map(WithinStep::Item),
            None if paused => Ok(WithinStep::Paused),
            None => Ok(WithinStep::Done),
        }
    }

    /// Walks the tree to the next item. It calls `pause_after_visit` after each
    /// internal node and returns `None` early if that returns `true`.
    #[inline]
    fn advance(
        &mut self,
        mut pause_after_visit: impl FnMut() -> bool,
    ) -> Option<Result<LookupResult<'de, S>, MaxMindDbError>> {
        while let Some(mut current) = self.stack.pop() {
            loop {
                let bit_count = current.ip_int.bit_count();

                // Only internal IPv4 subtrees have aliases. Terminal records can be shared.
                if !self.options.include_aliased_networks
                    && self.has_ipv4_subtree
                    && self.reader.ipv4_start != 0
                    && current.node == self.reader.ipv4_start
                    && bit_count == 128
                    && !current.ip_int.is_ipv4_in_ipv6()
                {
                    break;
                }

                match current.node.cmp(&self.node_count) {
                    Ordering::Greater => {
                        // This is a data node, emit it and we're done (until the following next call)
                        // Resolve the pointer to a data offset
                        let data_offset = match self.reader.resolve_data_pointer(current.node) {
                            Ok(offset) => offset,
                            Err(e) => return Some(Err(e)),
                        };

                        // Check if we should skip empty values
                        if self.options.skip_empty_values {
                            match self.is_empty_value_at(data_offset) {
                                Ok(true) => break, // Skip empty value
                                Ok(false) => {}    // Not empty, proceed
                                Err(e) => return Some(Err(e)),
                            }
                        }

                        let network_kind = self.network_kind(&current);
                        let ip_addr = network_ip_addr(network_kind, current.ip_int);

                        return Some(Ok(LookupResult::new_found(
                            self.reader,
                            data_offset,
                            current.prefix_len as u8,
                            ip_addr,
                            LookupSource::Iter,
                            network_kind,
                        )));
                    }
                    Ordering::Equal => {
                        // Dead end (no data) - include if option is set
                        if self.options.include_networks_without_data {
                            let network_kind = self.network_kind(&current);
                            let ip_addr = network_ip_addr(network_kind, current.ip_int);
                            return Some(Ok(LookupResult::new_not_found(
                                self.reader,
                                current.prefix_len as u8,
                                ip_addr,
                                LookupSource::Iter,
                                network_kind,
                            )));
                        }
                        // Otherwise skip (current behavior)
                        break;
                    }
                    Ordering::Less => {
                        if current.prefix_len >= bit_count {
                            // A cyclic tree can repeat this for every remaining
                            // network, up to 2^128 times, so end the iteration.
                            self.stack.clear();
                            return Some(Err(search_tree_too_deep_error()));
                        }
                        // Each visit adds two nodes to walk, so this also limits
                        // the leaves and the aliases skipped above.
                        if self.remaining_visits == 0 {
                            self.stack.clear();
                            return Some(Err(too_many_visits_error()));
                        }
                        self.remaining_visits -= 1;

                        // Visit the children in order: save the right one
                        // (1-bit) and continue with the left one (0-bit).
                        let right = self.reader.read_node(current.node, 1);
                        let left = self.reader.read_node(current.node, 0);
                        let mut right_ip_int = current.ip_int;
                        right_ip_int.set_bit(current.prefix_len);
                        let prefix_len = current.prefix_len + 1;
                        self.stack.push(WithinNode {
                            node: right,
                            ip_int: right_ip_int,
                            prefix_len,
                        });
                        current.node = left;
                        current.prefix_len = prefix_len;

                        // With the left child, the stack holds the whole
                        // position, so the next call continues here.
                        if pause_after_visit() {
                            self.stack.push(current);
                            return None;
                        }
                    }
                }
            }
        }
        None
    }

    #[inline(always)]
    fn network_kind(&self, node: &WithinNode) -> NetworkKind {
        match node.ip_int {
            IpInt::V4(_) if self.reader.metadata().ip_version == 6 && !self.has_ipv4_subtree => {
                NetworkKind::V6
            }
            IpInt::V4(_) => NetworkKind::V4,
            IpInt::V6(_)
                if node.ip_int.is_ipv4_in_ipv6()
                    && self.has_ipv4_subtree
                    && node.prefix_len >= self.reader.ipv4_start_bit_depth =>
            {
                NetworkKind::V4InV6Subtree
            }
            IpInt::V6(_) => NetworkKind::V6,
        }
    }

    /// Check if the value at the given data offset is an empty map or array.
    fn is_empty_value_at(&self, data_offset: usize) -> Result<bool, MaxMindDbError> {
        let mut dec = decoder::Decoder::new(self.reader.data_section()?, data_offset);
        let (size, type_num) = dec
            .peek_type()
            .map_err(|error| error.with_invalid_database_offset_base(self.reader.pointer_base))?;
        match type_num {
            decoder::TYPE_MAP | decoder::TYPE_ARRAY => Ok(size == 0),
            _ => Ok(false), // Non-container types are never "empty"
        }
    }
}

#[inline(always)]
fn network_ip_addr(network_kind: NetworkKind, ip_int: IpInt) -> IpAddr {
    let ip_addr = ip_int_to_addr(&ip_int);
    match (network_kind, ip_int, ip_addr) {
        // Low IPv6 tree keys are normally formatted as IPv4 addresses for IPv4
        // subtree records. When the record is really IPv6, preserve the low
        // IPv6 bits instead of collapsing the network to ::.
        (NetworkKind::V6, IpInt::V6(ip), IpAddr::V4(_)) => IpAddr::V6(ip.into()),
        // Defensive fallback for IPv4 CIDR iteration in IPv6 databases without
        // an IPv4 subtree. Reader::within() should seed those as IpInt::V6(0).
        (NetworkKind::V6, IpInt::V4(_), IpAddr::V4(_)) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        (_, _, ip_addr) => ip_addr,
    }
}

/// Convert IpInt to IpAddr
#[inline(always)]
pub(crate) fn ip_int_to_addr(ip_int: &IpInt) -> IpAddr {
    match ip_int {
        IpInt::V4(ip) => IpAddr::V4((*ip).into()),
        IpInt::V6(ip) => {
            // Check if this is an IPv4-mapped IPv6 address.
            if *ip <= 0xFFFFFFFF {
                IpAddr::V4((*ip as u32).into())
            } else {
                IpAddr::V6((*ip).into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use crate::result::NetworkKind;

    use super::{network_ip_addr, IpInt};

    #[test]
    fn network_ip_addr_preserves_low_ipv6_bits() {
        assert_eq!(
            network_ip_addr(NetworkKind::V6, IpInt::V6(1)),
            IpAddr::V6(Ipv6Addr::from(1_u128))
        );
    }

    #[test]
    fn network_ip_addr_formats_ipv4_subtree_records_as_ipv4() {
        assert_eq!(
            network_ip_addr(NetworkKind::V4InV6Subtree, IpInt::V6(1)),
            IpAddr::V4(Ipv4Addr::from(1_u32))
        );
    }
}
