#![deny(trivial_casts, trivial_numeric_casts, unused_import_braces)]
// docs.rs builds on nightly with `--cfg docsrs`. `doc_cfg` labels items gated
// on a feature, such as the `mmap` API, with the feature they need.
#![cfg_attr(docsrs, feature(doc_cfg))]
//! Read GeoIP2, GeoLite2, and custom MaxMind DB files.
//!
//! Open a [`Reader`] once and reuse it for each address. [`Reader::lookup()`]
//! returns a [`LookupResult`] without decoding the record. You can read just
//! one field or decode the record into a [`geoip2`] type or your own Serde type.
//!
//! # Look up a country code
//!
//! ```
//! use maxminddb::{path, Reader};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let file = "test-data/test-data/GeoIP2-City-Test.mmdb";
//! # /*
//! let file = "GeoLite2-City.mmdb";
//! # */
//! let reader = Reader::open_readfile(file)?;
//! let result = reader.lookup("89.160.20.128".parse()?)?;
//! let code: Option<&str> = result.decode_path(&path!["country", "iso_code"])?;
//! println!("{}", code.unwrap_or("Unknown"));
//! # assert_eq!(code, Some("SE"));
//! # Ok(())
//! # }
//! ```
//!
//! The country code borrows from the database. If the address has no record
//! or the record has no country code, [`LookupResult::decode_path()`] returns
//! `Ok(None)`. Use [`LookupResult::has_data()`] to tell these cases apart.
//!
//! # Read a City record
//!
//! ```
//! use maxminddb::{geoip2, Reader};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let file = "test-data/test-data/GeoIP2-City-Test.mmdb";
//! # /*
//! let file = "GeoLite2-City.mmdb";
//! # */
//! let reader = Reader::open_readfile(file)?;
//! let result = reader.lookup("89.160.20.128".parse()?)?;
//! if let Some(city) = result.decode::<geoip2::City>()? {
//!     println!("City: {}", city.city.names.english.unwrap_or("Unknown"));
//!     println!("Country: {}", city.country.iso_code.unwrap_or("Unknown"));
//! }
//! # Ok(())
//! # }
//! ```
//!
//! For a range of addresses, use [`Reader::within()`]. To visit the whole
//! database, use [`Reader::networks()`]. Both iterators yield a
//! [`Result`] with either a [`LookupResult`] or a [`MaxMindDbError`].
//!
//! # Sharing a reader
//!
//! `Reader<S>` is `Send` when `S` is `Send`, and `Sync` when `S` is `Sync`.
//! You can share the reader returned by [`Reader::open_readfile()`] across
//! threads.
//!
//! ```
//! fn assert_send_sync<T: Send + Sync>() {}
//! assert_send_sync::<maxminddb::Reader<Vec<u8>>>();
//! ```
//!
//! For a custom source, the traits depend on the type you pass to
//! [`Reader::from_source()`]. For example, `Reader<std::rc::Rc<[u8]>>`
//! implements neither trait.
//!
//! # Optional features
//!
//! Both features are off by default.
//!
//! - `mmap` adds `Reader::open_mmap()` for memory-mapped files. The file must
//!   stay unchanged while the reader exists.
//! - `unsafe-str-decode` skips UTF-8 checks when decoding data-section
//!   strings into Rust `str` or `String` values. Only enable it for trusted
//!   databases. Invalid UTF-8 in a record can cause undefined behavior.
//!   The reader still checks the metadata strings it decodes, so opening a
//!   database does not rely on that trust. [`Reader::verify()`] checks
//!   every string, and you can call it before the first lookup.
//!
//! For language bindings that validate strings during conversion, see
//! [`deserialize_any_with_raw_strings()`].

mod decoder;
mod error;
pub mod geoip2;
mod metadata;
mod reader;
mod result;
mod within;

// Re-export public types
pub use decoder::deserialize_any_with_raw_strings;
pub use error::MaxMindDbError;
pub use metadata::Metadata;
pub use reader::Reader;
pub use result::{LookupResult, PathElement};
pub use within::{Within, WithinOptions};

#[cfg(feature = "mmap")]
pub use memmap2::Mmap;

/// Internal entry points for the cargo-fuzz targets.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    use serde::Deserialize;

    use crate::decoder::{Decoder, VerificationState};
    use crate::MaxMindDbError;

    /// Deserialize one data-section value through the Serde decoder.
    pub fn decode<'de, T>(data: &'de [u8]) -> Result<T, MaxMindDbError>
    where
        T: Deserialize<'de>,
    {
        T::deserialize(&mut Decoder::new(data, 0)).map_err(Into::into)
    }

    /// Validate one data-section value through the verification decoder.
    pub fn verify(data: &[u8]) -> Result<(), MaxMindDbError> {
        Decoder::new(data, 0)
            .skip_value_for_verification(&mut VerificationState::new(data.len()))
            .map_err(Into::into)
    }
}
