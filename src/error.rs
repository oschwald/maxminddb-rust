//! Error types for MaxMind DB operations.

use std::fmt::Display;
use std::io;

use ipnetwork::IpNetworkError;
use serde::de;

/// Error returned by MaxMind DB operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum MaxMindDbError {
    /// The database file is invalid or corrupted.
    InvalidDatabase {
        /// Description of what is invalid.
        message: String,
        /// Byte offset from the start of the database file. When decoding
        /// a standalone section, the offset starts at that section.
        offset: Option<usize>,
    },

    /// An I/O error occurred while reading the database.
    Io(io::Error),

    /// Memory mapping failed.
    #[cfg(feature = "mmap")]
    Mmap(io::Error),

    /// Error decoding data from the database.
    Decoding {
        /// Description of the decoding error.
        message: String,
        /// Byte offset from the start of the data section for records,
        /// or from the first byte after the metadata marker for metadata.
        offset: Option<usize>,
        /// Path to the field, such as `/city/names/en`, for `decode_path()`.
        path: Option<String>,
    },

    /// The decoder expanded too many values or bytes, verification exceeded
    /// one of its limits or could not allocate memory, or network iteration
    /// visited too many nodes.
    ///
    /// A valid database can exceed these limits. See
    /// [`crate::LookupResult::decode()`], [`crate::Reader::verify()`], and
    /// [`crate::Within`].
    /// If a Serde visitor rejects a value because of its own limit,
    /// the reader returns [`MaxMindDbError::Decoding`].
    ResourceLimit {
        /// Description of the limit that was exceeded.
        message: String,
        /// Byte offset from the start of the data section for records,
        /// or from the first byte after the metadata marker for metadata.
        offset: Option<usize>,
        /// Path reached by `decode_path()`, such as `/subdivisions`.
        path: Option<String>,
    },

    /// The provided network/CIDR is invalid.
    InvalidNetwork(IpNetworkError),

    /// The provided input is invalid for this operation.
    InvalidInput {
        /// Description of what is invalid about the input.
        message: String,
    },
}

impl Display for MaxMindDbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidDatabase { message, offset } => {
                f.write_str(&format_invalid_database(message, offset))
            }
            Self::Io(error) => write!(f, "i/o error: {error}"),
            #[cfg(feature = "mmap")]
            Self::Mmap(error) => write!(f, "memory map error: {error}"),
            Self::Decoding {
                message,
                offset,
                path,
            } => f.write_str(&format_contextual_error(
                "decoding error",
                message,
                offset,
                path.as_deref(),
            )),
            Self::ResourceLimit {
                message,
                offset,
                path,
            } => f.write_str(&format_contextual_error(
                "resource limit exceeded",
                message,
                offset,
                path.as_deref(),
            )),
            Self::InvalidNetwork(error) => write!(f, "invalid network: {error}"),
            Self::InvalidInput { message } => write!(f, "invalid input: {message}"),
        }
    }
}

impl std::error::Error for MaxMindDbError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            #[cfg(feature = "mmap")]
            Self::Mmap(error) => Some(error),
            Self::InvalidNetwork(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for MaxMindDbError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<IpNetworkError> for MaxMindDbError {
    fn from(error: IpNetworkError) -> Self {
        Self::InvalidNetwork(error)
    }
}

fn format_invalid_database(message: &str, offset: &Option<usize>) -> String {
    match offset {
        Some(off) => format!("invalid database at offset {off}: {message}"),
        None => format!("invalid database: {message}"),
    }
}

fn format_contextual_error(
    prefix: &str,
    message: &str,
    offset: &Option<usize>,
    path: Option<&str>,
) -> String {
    match (offset, path) {
        (Some(off), Some(p)) => format!("{prefix} at offset {off} (path: {p}): {message}"),
        (Some(off), None) => format!("{prefix} at offset {off}: {message}"),
        (None, Some(p)) => format!("{prefix} (path: {p}): {message}"),
        (None, None) => format!("{prefix}: {message}"),
    }
}

impl MaxMindDbError {
    /// Creates an [`Self::InvalidDatabase`] error with just a message.
    pub fn invalid_database(message: impl Into<String>) -> Self {
        MaxMindDbError::InvalidDatabase {
            message: message.into(),
            offset: None,
        }
    }

    /// Creates an [`Self::InvalidDatabase`] error with message and offset.
    pub fn invalid_database_at(message: impl Into<String>, offset: usize) -> Self {
        MaxMindDbError::InvalidDatabase {
            message: message.into(),
            offset: Some(offset),
        }
    }

    /// Creates a [`Self::Decoding`] error with just a message.
    pub fn decoding(message: impl Into<String>) -> Self {
        MaxMindDbError::Decoding {
            message: message.into(),
            offset: None,
            path: None,
        }
    }

    /// Creates a [`Self::Decoding`] error with message and offset.
    pub fn decoding_at(message: impl Into<String>, offset: usize) -> Self {
        MaxMindDbError::Decoding {
            message: message.into(),
            offset: Some(offset),
            path: None,
        }
    }

    /// Creates a [`Self::Decoding`] error with message, offset, and path.
    pub fn decoding_at_path(
        message: impl Into<String>,
        offset: usize,
        path: impl Into<String>,
    ) -> Self {
        MaxMindDbError::Decoding {
            message: message.into(),
            offset: Some(offset),
            path: Some(path.into()),
        }
    }

    /// Creates a [`Self::ResourceLimit`] error with a message and offset.
    pub fn resource_limit_at(message: impl Into<String>, offset: usize) -> Self {
        MaxMindDbError::ResourceLimit {
            message: message.into(),
            offset: Some(offset),
            path: None,
        }
    }

    /// Translate a decoder-originated invalid-database offset from a section
    /// into the containing database. Other error variants intentionally retain
    /// their documented section-relative offsets.
    pub(crate) fn with_invalid_database_offset_base(self, base: usize) -> Self {
        match self {
            MaxMindDbError::InvalidDatabase {
                message,
                offset: Some(offset),
            } => MaxMindDbError::InvalidDatabase {
                message,
                offset: offset.checked_add(base),
            },
            _ => self,
        }
    }

    /// Creates an [`Self::InvalidInput`] error.
    pub fn invalid_input(message: impl Into<String>) -> Self {
        MaxMindDbError::InvalidInput {
            message: message.into(),
        }
    }
}

impl de::Error for MaxMindDbError {
    fn custom<T: Display>(msg: T) -> Self {
        MaxMindDbError::decoding(msg.to_string())
    }
}

impl From<Box<MaxMindDbError>> for MaxMindDbError {
    fn from(error: Box<MaxMindDbError>) -> Self {
        *error
    }
}

impl de::Error for Box<MaxMindDbError> {
    fn custom<T: Display>(msg: T) -> Self {
        Box::new(MaxMindDbError::decoding(msg.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn error_sources() {
        use std::error::Error as _;

        let err = MaxMindDbError::from(Error::new(ErrorKind::NotFound, "missing file"));
        assert_eq!(
            err.source()
                .unwrap()
                .downcast_ref::<io::Error>()
                .unwrap()
                .kind(),
            ErrorKind::NotFound
        );

        let err = MaxMindDbError::from(IpNetworkError::InvalidPrefix);
        assert!(matches!(
            err.source().unwrap().downcast_ref::<IpNetworkError>(),
            Some(IpNetworkError::InvalidPrefix)
        ));

        #[cfg(feature = "mmap")]
        {
            let err = MaxMindDbError::Mmap(Error::new(ErrorKind::PermissionDenied, "mmap"));
            assert_eq!(
                err.source()
                    .unwrap()
                    .downcast_ref::<io::Error>()
                    .unwrap()
                    .kind(),
                ErrorKind::PermissionDenied
            );
        }

        assert!(MaxMindDbError::invalid_database("bad data")
            .source()
            .is_none());
        assert!(MaxMindDbError::decoding("bad data").source().is_none());
        assert!(MaxMindDbError::resource_limit_at("limit", 0)
            .source()
            .is_none());
        assert!(MaxMindDbError::invalid_input("bad input")
            .source()
            .is_none());
    }

    #[test]
    fn test_error_display() {
        // Error without offset
        assert_eq!(
            format!(
                "{}",
                MaxMindDbError::invalid_database("something went wrong")
            ),
            "invalid database: something went wrong".to_owned(),
        );
        // Error with offset
        assert_eq!(
            format!(
                "{}",
                MaxMindDbError::invalid_database_at("something went wrong", 42)
            ),
            "invalid database at offset 42: something went wrong".to_owned(),
        );
        let io_err = Error::new(ErrorKind::NotFound, "file not found");
        assert_eq!(
            format!("{}", MaxMindDbError::from(io_err)),
            "i/o error: file not found".to_owned(),
        );

        #[cfg(feature = "mmap")]
        {
            let mmap_io_err = Error::new(ErrorKind::PermissionDenied, "mmap failed");
            assert_eq!(
                format!("{}", MaxMindDbError::Mmap(mmap_io_err)),
                "memory map error: mmap failed".to_owned(),
            );
        }

        // Decoding error without offset
        assert_eq!(
            format!("{}", MaxMindDbError::decoding("unexpected type")),
            "decoding error: unexpected type".to_owned(),
        );
        // Decoding error with offset
        assert_eq!(
            format!("{}", MaxMindDbError::decoding_at("unexpected type", 100)),
            "decoding error at offset 100: unexpected type".to_owned(),
        );
        // Decoding error with offset and path
        assert_eq!(
            format!(
                "{}",
                MaxMindDbError::decoding_at_path("unexpected type", 100, "/city/names/en")
            ),
            "decoding error at offset 100 (path: /city/names/en): unexpected type".to_owned(),
        );

        assert_eq!(
            format!(
                "{}",
                MaxMindDbError::resource_limit_at("too many values", 100)
            ),
            "resource limit exceeded at offset 100: too many values".to_owned(),
        );

        let net_err = IpNetworkError::InvalidPrefix;
        assert_eq!(
            format!("{}", MaxMindDbError::from(net_err)),
            "invalid network: invalid prefix".to_owned(),
        );

        // InvalidInput error
        assert_eq!(
            format!("{}", MaxMindDbError::invalid_input("bad address")),
            "invalid input: bad address".to_owned(),
        );
    }
}
