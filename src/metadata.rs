//! Database metadata types.

use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::error::MaxMindDbError;

/// Information about the database returned by [`crate::Reader::metadata()`].
///
/// The reader requires the exact numeric types in the MaxMind DB
/// specification. It rejects duplicate known fields and duplicate language
/// keys in [`description`](Self::description). It skips unknown fields
/// whose values use supported data types.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Metadata {
    /// Major version of the binary format (always 2).
    pub binary_format_major_version: u16,
    /// Minor version of the binary format.
    /// Minor versions are accepted for forward compatibility.
    pub binary_format_minor_version: u16,
    /// Unix timestamp when the database was built.
    pub build_epoch: u64,
    /// Database type, such as `GeoIP2-City` or `GeoLite2-Country`.
    pub database_type: String,
    /// Map of language codes to database descriptions.
    #[serde(deserialize_with = "deserialize_description")]
    pub description: BTreeMap<String, String>,
    /// Address family of the search tree. An IPv4 tree (`4`) supports only
    /// IPv4 queries. An IPv6 tree (`6`) also accepts IPv4 queries.
    pub ip_version: u16,
    /// Available languages. Empty if the database omits this optional field.
    #[serde(default)]
    pub languages: Vec<String>,
    /// Number of nodes in the search tree.
    pub node_count: u32,
    /// Width of each child pointer in the search tree, in bits (24, 28, or 32).
    pub record_size: u16,
}

/// Deserializes the `description` map, rejecting repeated language keys.
///
/// The spec requires metadata keys to be unique. Serde's derived struct
/// deserializer rejects duplicates of known top-level keys, but a plain
/// `BTreeMap` would silently keep the last value for a repeated key in the
/// nested `description` map.
fn deserialize_description<'de, D>(deserializer: D) -> Result<BTreeMap<String, String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct DescriptionVisitor;

    impl<'de> Visitor<'de> for DescriptionVisitor {
        type Value = BTreeMap<String, String>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("a map of language codes to descriptions")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut description = BTreeMap::new();
            while let Some((language, text)) = map.next_entry::<String, String>()? {
                match description.entry(language) {
                    Entry::Vacant(entry) => {
                        entry.insert(text);
                    }
                    Entry::Occupied(entry) => {
                        return Err(de::Error::custom(format!(
                            "duplicate key `{}` in metadata field `description`",
                            entry.key()
                        )));
                    }
                }
            }
            Ok(description)
        }
    }

    deserializer.deserialize_map(DescriptionVisitor)
}

impl Metadata {
    /// Returns the time the database was built.
    ///
    /// Returns [`MaxMindDbError::InvalidDatabase`] if this platform cannot
    /// represent [`build_epoch`](Self::build_epoch) as a [`SystemTime`].
    ///
    /// # Example
    ///
    /// ```
    /// use maxminddb::Reader;
    ///
    /// let reader = Reader::open_readfile("test-data/test-data/GeoIP2-City-Test.mmdb").unwrap();
    /// let build_time = reader.metadata().build_time().unwrap();
    /// println!("Database built: {:?}", build_time);
    /// ```
    #[inline]
    pub fn build_time(&self) -> Result<SystemTime, MaxMindDbError> {
        UNIX_EPOCH
            .checked_add(Duration::from_secs(self.build_epoch))
            .ok_or_else(|| {
                MaxMindDbError::invalid_database(format!(
                    "build_epoch - Unix timestamp is too large to represent as SystemTime: {}",
                    self.build_epoch
                ))
            })
    }
}
