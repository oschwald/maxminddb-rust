//! Binary format decoder for MaxMind DB files.
//!
//! This module implements deserialization of the MaxMind DB binary format
//! into Rust types via serde. The decoder handles all MaxMind DB data types
//! including pointers, maps, arrays, and primitive types.
//!
//! Most users should not need to interact with this module directly.
//! Use [`Reader::lookup()`](crate::Reader::lookup) for normal lookups.

use serde::de::{
    self, value::BorrowedBytesDeserializer, DeserializeSeed, Deserializer, MapAccess, SeqAccess,
    Visitor,
};
use serde::forward_to_deserialize_any;

use crate::error::MaxMindDbError;

mod key;
mod utf8;
mod verification;
use key::KeyKind;
pub(crate) use verification::VerificationState;

// MaxMind DB type constants
const TYPE_EXTENDED: usize = 0;
pub(crate) const TYPE_POINTER: usize = 1;
const TYPE_STRING: usize = 2;
const TYPE_DOUBLE: usize = 3;
const TYPE_BYTES: usize = 4;
const TYPE_UINT16: usize = 5;
const TYPE_UINT32: usize = 6;
pub(crate) const TYPE_MAP: usize = 7;
const TYPE_INT32: usize = 8;
const TYPE_UINT64: usize = 9;
const TYPE_UINT128: usize = 10;
pub(crate) const TYPE_ARRAY: usize = 11;
const TYPE_BOOL: usize = 14;
const TYPE_FLOAT: usize = 15;

const RAW_STRINGS_NEWTYPE: &str = "$maxminddb::raw_strings";

/// Maximum recursion depth for nested data structures.
/// This matches the value used in libmaxminddb and the Go reader.
///
/// Decoding recurses once per level. An unoptimized build gives every local
/// of an inlined callee its own stack slot, so the `inline(always)` header
/// and scalar helpers made each level take about 5 KiB there, and 512 levels
/// overflowed a 2 MiB thread stack. Builds with debug assertions use
/// `#[inline]` for the header and key readers and the pointer and dynamic
/// value decoders. An unoptimized build does not inline a hint, and an
/// optimized one with debug assertions, such as a fuzz build, still may. Rust
/// has no `cfg` for the optimization level, and debug assertions are on in
/// Cargo's unoptimized profiles and off in its optimized ones, so release
/// builds still force the inlining.
const MAXIMUM_DATA_STRUCTURE_DEPTH: u16 = 512;

/// Maximum number of logical values decoded in one container-shaped operation.
/// A container reserves all of its children before the visitor enters it, so a
/// pointer fan-out exhausts the budget without a counter update on every scalar
/// header. A pointer and the value it resolves to are one logical occurrence.
const MAXIMUM_DATA_STRUCTURE_VALUES: u32 = 1 << 16;

/// Maximum total string and bytes payload delivered through budgeted decode
/// paths. Re-decoding a shared target recharges its payload. Payload reached
/// only through `skip_value`, including an unknown or `IgnoredAny` value, is not
/// materialized or charged. Keys exposed to a dynamically shaped map visitor
/// are conservatively precharged before the visitor's key seed runs, even when
/// that seed ignores them.
const MAXIMUM_DATA_STRUCTURE_BYTES: usize = 2 << 20;

/// Identifier bytes covered by the logical-value budget rather than the
/// payload counter. At most one identifier occurs per reserved logical value,
/// so this allowance can add no more than another 2 MiB per operation while
/// keeping ordinary short schema keys off the payload-accounting hot path.
const MAXIMUM_UNCHARGED_IDENTIFIER_BYTES: usize =
    MAXIMUM_DATA_STRUCTURE_BYTES / MAXIMUM_DATA_STRUCTURE_VALUES as usize;

// Depth, the logical-value count, and the decoder flags share one word,
// preserving Decoder's existing size on 64-bit targets. Keeping the payload
// allowance separate avoids extracting and replacing it for every string.
const DEPTH_MASK: u32 = (1 << 10) - 1;
const BUDGET_VALUES_SHIFT: u32 = 10;
const BUDGET_VALUES_MASK: u32 = ((1 << 17) - 1) << BUDGET_VALUES_SHIFT;
const BUDGET_ACTIVE_MASK: u32 = 1 << 27;
const METADATA_MASK: u32 = 1 << 28;

/// Lower limit for values skipped through unknown fields or IgnoredAny.
/// Skipping is recursive and can be reached by corrupt data that callers did
/// not explicitly request, so keep the limit below small default thread stacks.
const MAXIMUM_SKIPPED_DATA_STRUCTURE_DEPTH: u16 = 128;

const NO_INLINE_LEN: usize = 0xff;

/// Payload length for each control byte that gives a valid length on its own,
/// or `NO_INLINE_LEN`. Skipping looks the length up instead of branching on the
/// type, because the mix of types in a record is hard to predict.
static INLINE_PAYLOAD_LEN: [u8; 256] = {
    let mut table = [NO_INLINE_LEN as u8; 256];
    let mut ctrl = 0;
    while ctrl < 256 {
        let size = ctrl & 0x1f;
        match ctrl >> 5 {
            TYPE_POINTER => table[ctrl] = (size >> 3) as u8 + 1,
            TYPE_STRING | TYPE_BYTES if size < 29 => table[ctrl] = size as u8,
            TYPE_DOUBLE if size == 8 => table[ctrl] = 8,
            TYPE_UINT16 if size <= 2 => table[ctrl] = size as u8,
            TYPE_UINT32 if size <= 4 => table[ctrl] = size as u8,
            _ => {}
        }
        ctrl += 1;
    }
    table
};

macro_rules! decode_int_like {
    ($name:ident, $ty:ty, $max_size:expr, $label:literal, $zero:expr) => {
        fn $name(&mut self, size: usize) -> DecodeResult<$ty> {
            match size {
                s if s <= $max_size => {
                    let new_offset = self
                        .current_ptr
                        .checked_add(size)
                        .filter(|&offset| offset <= self.buf.len())
                        .ok_or_else(|| {
                            self.invalid_db_error(&format!("{} of size {}", $label, size))
                        })?;
                    let value = self
                        .slice(self.current_ptr, new_offset)
                        .iter()
                        .fold($zero, |acc, &b| (acc << 8) | <$ty>::from(b));
                    self.current_ptr = new_offset;
                    Ok(value)
                }
                s => Err(self.invalid_db_error(&format!("{} of size {}", $label, s))),
            }
        }
    };
}

macro_rules! deserialize_direct_scalar {
    ($name:ident, $expected_type:ident, $label:literal, $visit:ident, $decode:ident
        $(, $narrow_type:ident => $narrow_decode:ident)*) => {
        fn $name<V>(self, visitor: V) -> DecodeResult<V::Value>
        where
            V: Visitor<'de>,
        {
            let value = self.decode_direct_or(
                $expected_type,
                Decoder::$decode,
                |de, _size, type_num| match type_num {
                    $(
                        $narrow_type if de.state & METADATA_MASK == 0 => {
                            de.$narrow_decode(_size).map(Into::into)
                        }
                    )*
                    _ => Err(de.type_mismatch($label, type_num)),
                },
            )?;
            visitor.$visit(value)
        }
    };
}

macro_rules! deserialize_direct_payload {
    ($name:ident, $expected_type:expr, $label:literal, $visit:ident, $decode:ident) => {
        #[cfg_attr(feature = "unsafe-str-decode", inline(always))]
        fn $name<V>(self, visitor: V) -> DecodeResult<V::Value>
        where
            V: Visitor<'de>,
        {
            self.decode_direct($expected_type, $label, |de, size| {
                de.count_payload(size)?;
                visitor.$visit(de.$decode(size)?)
            })
        }
    };
}

enum Value<'a, 'de> {
    Any { prev_ptr: usize },
    Bytes(&'de [u8]),
    String(&'de str),
    RawString(&'de [u8]),
    Bool(bool),
    I32(i32),
    U16(u16),
    U32(u32),
    U64(u64),
    U128(u128),
    F64(f64),
    F32(f32),
    Map(MapAccessor<'a, 'de, true>),
    Array(ArrayAccess<'a, 'de>),
}

/// Decoder for MaxMind DB binary format.
///
/// Implements serde's `Deserializer` trait. Handles pointer resolution,
/// type coercion, and nested data structures.
#[derive(Debug)]
pub(crate) struct Decoder<'de> {
    buf: &'de [u8],
    current_ptr: usize,
    state: u32,
    payload_remaining: u32,
}

impl<'de> Decoder<'de> {
    /// Creates a decoder over all of `buf`.
    pub(crate) fn new(buf: &'de [u8], start_ptr: usize) -> Decoder<'de> {
        Decoder {
            buf,
            current_ptr: start_ptr,
            state: 0,
            payload_remaining: MAXIMUM_DATA_STRUCTURE_BYTES as u32,
        }
    }

    /// The MMDB spec requires exact numeric types in metadata.
    pub(crate) fn for_metadata(buf: &'de [u8]) -> Self {
        let mut decoder = Self::new(buf, 0);
        decoder.state |= METADATA_MASK;
        decoder
    }

    /// Look for the major version after metadata decoding fails. A newer
    /// format may put an unfamiliar value before the version field.
    pub(crate) fn metadata_major_version(&mut self) -> DecodeResult<Option<u16>> {
        let (entries, kind) = self.consume_container_header()?;
        if kind != TYPE_MAP {
            return Ok(None);
        }
        for _ in 0..entries {
            if self.read_str_as_bytes()? == b"binary_format_major_version" {
                return serde::Deserialize::deserialize(self).map(Some);
            }
            let (size, kind) = self.size_and_type()?;
            if is_known_type(kind) {
                self.skip_value_inner(size, kind, 0)?;
            } else {
                // Only for this diagnostic, treat an unsupported type's
                // size as its byte length. This includes types 12 and 13.
                self.skip_bytes(size, "metadata value")?;
            }
        }
        Ok(None)
    }

    /// Creates a decoder that reads no further than `limit`.
    ///
    /// # Panics
    ///
    /// Panics if `limit > buf.len()`.
    #[cfg(test)]
    pub(crate) fn new_with_limit(buf: &'de [u8], start_ptr: usize, limit: usize) -> Decoder<'de> {
        assert!(
            limit <= buf.len(),
            "decoder limit {limit} exceeds buffer length {}",
            buf.len()
        );
        Decoder::new(&buf[..limit], start_ptr)
    }

    #[inline(always)]
    fn activate_budget(&mut self) {
        if self.state & BUDGET_ACTIVE_MASK == 0 {
            // The value that caused activation is the top-level budgeted value.
            self.state |= BUDGET_ACTIVE_MASK | (1 << BUDGET_VALUES_SHIFT);
        }
    }

    /// Check and increment depth, returning error if limit exceeded.
    #[inline]
    fn enter_nested(&mut self) -> DecodeResult<()> {
        if self.at_depth_limit() {
            return Err(self.invalid_db_error(
                "exceeded maximum data structure depth; database is likely corrupt",
            ));
        }
        self.state += 1;
        Ok(())
    }

    #[inline]
    fn at_depth_limit(&self) -> bool {
        self.state & DEPTH_MASK >= u32::from(MAXIMUM_DATA_STRUCTURE_DEPTH)
    }

    /// Decrement depth when exiting a nested structure.
    #[inline]
    fn exit_nested(&mut self) {
        if self.state & DEPTH_MASK != 0 {
            self.state -= 1;
        }
    }

    /// Reserve logical child values before entering a container. Charging the
    /// complete child count up front bounds both flat containers and pointer
    /// fan-out without touching the scalar decode hot path.
    #[inline(always)]
    fn reserve_values(&mut self, count: usize) -> DecodeResult<()> {
        if self.state & BUDGET_ACTIVE_MASK == 0 {
            return Ok(());
        }
        let values_used = ((self.state & BUDGET_VALUES_MASK) >> BUDGET_VALUES_SHIFT) as usize;
        if count > MAXIMUM_DATA_STRUCTURE_VALUES as usize - values_used {
            return Err(
                self.resource_limit_error("exceeded maximum number of data structure values")
            );
        }
        self.state += (count as u32) << BUDGET_VALUES_SHIFT;
        Ok(())
    }

    #[inline(always)]
    fn reserve_container_values(&mut self, size: usize, type_num: usize) -> DecodeResult<()> {
        // A scalar decoded on its own cannot fan out. The first map or array is
        // the point at which one encoded value can produce unbounded work, so
        // activate the shared operation budget here for every Serde shape.
        self.activate_budget();
        let count = if type_num == TYPE_MAP {
            size.saturating_mul(2)
        } else {
            debug_assert_eq!(type_num, TYPE_ARRAY);
            size
        };
        self.reserve_values(count)
    }

    /// Charge a string or bytes payload against the per-decode byte budget,
    /// returning an error once the total exceeds the limit. This bounds a
    /// payload amplification: many pointers to one large value each recharge the
    /// budget, so the decoder will not repeatedly deliver more payload than the
    /// limit no matter how heavily a target is shared. A custom visitor may
    /// still allocate a representation larger than the borrowed input. Small
    /// fixed-width scalars are not charged.
    #[inline(always)]
    fn count_payload(&mut self, size: usize) -> DecodeResult<()> {
        if self.state & BUDGET_ACTIVE_MASK == 0 {
            return Ok(());
        }
        if size > self.payload_remaining as usize {
            return Err(self.resource_limit_error(
                "exceeded maximum size of data structure string and bytes values",
            ));
        }
        self.payload_remaining -= size as u32;
        Ok(())
    }

    /// Charge identifier payload beyond the portion already covered by the
    /// logical-value budget. Ordinary short schema keys remain free from
    /// payload-counter updates.
    #[inline(always)]
    fn count_identifier_payload(&mut self, size: usize) -> DecodeResult<()> {
        if size <= MAXIMUM_UNCHARGED_IDENTIFIER_BYTES {
            return Ok(());
        }
        self.count_long_identifier_payload(size)
    }

    #[cold]
    #[inline(never)]
    fn count_long_identifier_payload(&mut self, size: usize) -> DecodeResult<()> {
        self.count_payload(size - MAXIMUM_UNCHARGED_IDENTIFIER_BYTES)
    }

    // The error constructors below are cold and never inlined. This keeps
    // successful decode paths small.

    /// Create an InvalidDatabase error with current offset context.
    #[cold]
    #[inline(never)]
    fn invalid_db_error(&self, msg: &str) -> DecoderError {
        MaxMindDbError::invalid_database_at(msg, self.current_ptr).into()
    }

    /// Create a Decoding error with current offset context.
    #[cold]
    #[inline(never)]
    fn decode_error(&self, msg: &str) -> DecoderError {
        MaxMindDbError::decoding_at(msg, self.current_ptr).into()
    }

    /// Create a ResourceLimit error with current offset context.
    #[cold]
    #[inline(never)]
    fn resource_limit_error(&self, msg: &str) -> DecoderError {
        MaxMindDbError::resource_limit_at(msg, self.current_ptr).into()
    }

    #[cold]
    #[inline(never)]
    fn type_mismatch(&self, label: &str, type_num: usize) -> DecoderError {
        if type_num > usize::from(u8::MAX) {
            self.invalid_db_error(&format!("unknown data type: {type_num}"))
        } else {
            self.decode_error(&format!("expected {label}, got type {type_num}"))
        }
    }

    #[inline]
    pub(crate) fn offset(&self) -> usize {
        self.current_ptr
    }

    #[inline(always)]
    fn checked_offset(&self, size: usize, label: &str) -> DecodeResult<usize> {
        let new_offset = self.current_ptr.wrapping_add(size);
        if new_offset < self.current_ptr || new_offset > self.buf.len() {
            return Err(self.invalid_db_error(&format!("{label} of size {size}")));
        }
        Ok(new_offset)
    }

    #[inline(always)]
    fn slice(&self, start: usize, end: usize) -> &'de [u8] {
        debug_assert!(start <= end);
        debug_assert!(end <= self.buf.len());
        // SAFETY: All callers reach this helper only after checking `end <= self.buf.len()`.
        unsafe { self.buf.get_unchecked(start..end) }
    }

    #[inline(always)]
    fn skip_bytes(&mut self, size: usize, label: &str) -> DecodeResult<()> {
        debug_assert!(self.current_ptr <= self.buf.len());
        if size > self.buf.len() - self.current_ptr {
            return Err(self.invalid_db_error(&format!("{label} of size {size}")));
        }
        self.current_ptr += size;
        Ok(())
    }

    #[inline(always)]
    fn eat_byte(&mut self) -> DecodeResult<u8> {
        if self.current_ptr >= self.buf.len() {
            return Err(self.invalid_db_error("unexpected end of buffer"));
        }
        // SAFETY: The check above proves `current_ptr < self.buf.len()`.
        let b = unsafe { *self.buf.get_unchecked(self.current_ptr) };
        self.current_ptr += 1;
        Ok(b)
    }

    #[inline(always)]
    fn size_from_ctrl_byte(&mut self, ctrl_byte: u8, type_num: usize) -> DecodeResult<usize> {
        let size = (ctrl_byte & 0x1f) as usize;
        if size < 29 {
            return Ok(size);
        }
        self.extended_size(size, type_num)
    }

    // Kept separate from size_from_ctrl_byte for speed. The same code written
    // inline there made the lookup and decode benchmarks 2-10% slower.
    #[inline(always)]
    fn extended_size(&mut self, size: usize, type_num: usize) -> DecodeResult<usize> {
        debug_assert!((29..=31).contains(&size));
        // Pointers use the five bits as SSVVV, not as an extended length:
        // sizes 29-31 are four-byte pointers whose low three bits are ignored.
        if type_num == TYPE_POINTER {
            return Ok(size);
        }
        match size {
            29 => Ok(29_usize + self.eat_byte()? as usize),
            30 => {
                let b0 = self.eat_byte()? as usize;
                let b1 = self.eat_byte()? as usize;
                Ok(285_usize + (b0 << 8) + b1)
            }
            _ => {
                let b0 = self.eat_byte()? as usize;
                let b1 = self.eat_byte()? as usize;
                let b2 = self.eat_byte()? as usize;
                Ok(65_821_usize + (b0 << 16) + (b1 << 8) + b2)
            }
        }
    }

    // Only a hint in debug builds. See MAXIMUM_DATA_STRUCTURE_DEPTH.
    #[cfg_attr(debug_assertions, inline)]
    #[cfg_attr(not(debug_assertions), inline(always))]
    fn size_and_type(&mut self) -> DecodeResult<(usize, usize)> {
        let ctrl_byte = self.eat_byte()?;
        let mut type_num = usize::from(ctrl_byte >> 5);
        // Extended type: type 0 means read next byte for actual type
        if type_num == TYPE_EXTENDED {
            type_num = self.extended_type()?;
        }
        self.size_from_ctrl_byte(ctrl_byte, type_num)
            .map(|size| (size, type_num))
    }

    #[inline]
    fn extended_type(&mut self) -> DecodeResult<usize> {
        let byte = self.eat_byte()?;
        if byte == 0 {
            return Err(self.invalid_db_error("invalid extended type byte 0"));
        }
        // Extended types start at 8. Widen before adding to avoid overflow.
        Ok(usize::from(byte) + TYPE_MAP)
    }

    fn decode_any<V: Visitor<'de>>(&mut self, visitor: V) -> DecodeResult<V::Value> {
        self.activate_budget();
        self.decode_any_impl::<false, V>(visitor)
    }

    fn decode_any_impl<const RAW_STRINGS: bool, V: Visitor<'de>>(
        &mut self,
        visitor: V,
    ) -> DecodeResult<V::Value> {
        match self.decode_any_value::<RAW_STRINGS>()? {
            Value::Any { prev_ptr } => {
                if let Err(error) = self.enter_nested() {
                    self.current_ptr = prev_ptr;
                    return Err(error);
                }
                let res = self.decode_any_impl::<RAW_STRINGS, V>(visitor);
                self.exit_nested();
                self.current_ptr = prev_ptr;
                res
            }
            Value::Bool(x) => visitor.visit_bool(x),
            Value::Bytes(x) => visitor.visit_borrowed_bytes(x),
            Value::String(x) => visitor.visit_borrowed_str(x),
            Value::RawString(x) => {
                visitor.visit_newtype_struct(BorrowedBytesDeserializer::<DecoderError>::new(x))
            }
            Value::I32(x) => visitor.visit_i32(x),
            Value::U16(x) => visitor.visit_u16(x),
            Value::U32(x) => visitor.visit_u32(x),
            Value::U64(x) => visitor.visit_u64(x),
            Value::U128(x) => visitor.visit_u128(x),
            Value::F64(x) => visitor.visit_f64(x),
            Value::F32(x) => visitor.visit_f32(x),
            // Maps and arrays enter_nested in decode_any_value; exit when done
            Value::Map(x) => {
                let res = visitor.visit_map(x);
                self.exit_nested();
                res
            }
            Value::Array(x) => {
                let res = visitor.visit_seq(x);
                self.exit_nested();
                res
            }
        }
    }

    fn deserialize_fixed_size_array<V>(&mut self, len: usize, visitor: V) -> DecodeResult<V::Value>
    where
        V: Visitor<'de>,
    {
        self.decode_direct(TYPE_ARRAY, "array", |de, size| {
            if size != len {
                return Err(de.decode_error(&format!(
                    "expected tuple of length {len}, got array of length {size}"
                )));
            }

            de.reserve_container_values(size, TYPE_ARRAY)?;
            de.enter_nested()?;
            let res = visitor.visit_seq(ArrayAccess { de, count: size });
            de.exit_nested();
            res
        })
    }

    // Only a hint in debug builds. See MAXIMUM_DATA_STRUCTURE_DEPTH.
    #[cfg_attr(debug_assertions, inline)]
    #[cfg_attr(not(debug_assertions), inline(always))]
    fn decode_any_value<const RAW_STRINGS: bool>(&mut self) -> DecodeResult<Value<'_, 'de>> {
        let (size, type_num) = self.size_and_type()?;

        Ok(match type_num {
            TYPE_POINTER => {
                let new_ptr = self.decode_pointer(size);
                let prev_ptr = self.current_ptr;
                self.current_ptr = new_ptr;

                Value::Any { prev_ptr }
            }
            TYPE_STRING if RAW_STRINGS => {
                self.count_payload(size)?;
                Value::RawString(self.read_string_bytes(size)?)
            }
            TYPE_STRING => {
                self.count_payload(size)?;
                Value::String(self.decode_string(size)?)
            }
            TYPE_DOUBLE => Value::F64(self.decode_double(size)?),
            TYPE_BYTES => {
                self.count_payload(size)?;
                Value::Bytes(self.decode_bytes(size)?)
            }
            TYPE_UINT16 => Value::U16(self.decode_uint16(size)?),
            TYPE_UINT32 => Value::U32(self.decode_uint32(size)?),
            TYPE_MAP => {
                self.reserve_container_values(size, TYPE_MAP)?;
                self.enter_nested()?;
                self.decode_map(size)
            }
            TYPE_INT32 => Value::I32(self.decode_int(size)?),
            TYPE_UINT64 => Value::U64(self.decode_uint64(size)?),
            TYPE_UINT128 => Value::U128(self.decode_uint128(size)?),
            TYPE_ARRAY => {
                self.reserve_container_values(size, TYPE_ARRAY)?;
                self.enter_nested()?;
                self.decode_array(size)
            }
            TYPE_BOOL => Value::Bool(self.decode_bool(size)?),
            TYPE_FLOAT => Value::F32(self.decode_float(size)?),
            u => return Err(self.invalid_db_error(&format!("unknown data type: {u}"))),
        })
    }

    fn decode_array(&mut self, size: usize) -> Value<'_, 'de> {
        Value::Array(ArrayAccess {
            de: self,
            count: size,
        })
    }

    fn decode_bool(&mut self, size: usize) -> DecodeResult<bool> {
        match size {
            0 | 1 => Ok(size != 0),
            s => Err(self.invalid_db_error(&format!("bool of size {s}"))),
        }
    }

    fn decode_bytes(&mut self, size: usize) -> DecodeResult<&'de [u8]> {
        let new_offset = self.checked_offset(size, "bytes")?;
        let u8_slice = self.slice(self.current_ptr, new_offset);
        self.current_ptr = new_offset;

        Ok(u8_slice)
    }

    fn decode_float(&mut self, size: usize) -> DecodeResult<f32> {
        let new_offset = self.checked_offset(size, "float")?;
        let value: [u8; 4] = self
            .slice(self.current_ptr, new_offset)
            .try_into()
            .map_err(|_| self.invalid_db_error(&format!("float of size {size}")))?;
        self.current_ptr = new_offset;
        let float_value = f32::from_be_bytes(value);
        Ok(float_value)
    }

    fn decode_double(&mut self, size: usize) -> DecodeResult<f64> {
        let new_offset = self.checked_offset(size, "double")?;
        let value: [u8; 8] = self
            .slice(self.current_ptr, new_offset)
            .try_into()
            .map_err(|_| self.invalid_db_error(&format!("double of size {size}")))?;
        self.current_ptr = new_offset;
        let float_value = f64::from_be_bytes(value);
        Ok(float_value)
    }

    decode_int_like!(decode_uint64, u64, 8, "u64", 0_u64);
    decode_int_like!(decode_uint128, u128, 16, "u128", 0_u128);

    #[inline(always)]
    fn read_u32_be(&mut self, size: usize, label: &str) -> DecodeResult<u32> {
        if size > 4 {
            return Err(self.invalid_db_error(&format!("{label} of size {size}")));
        }
        let new_offset = self
            .current_ptr
            .checked_add(size)
            .filter(|&offset| offset <= self.buf.len())
            .ok_or_else(|| self.invalid_db_error(&format!("{label} of size {}", size)))?;
        let bytes = self.slice(self.current_ptr, new_offset);
        let value = match bytes {
            [] => 0,
            [b0] => u32::from(*b0),
            [b0, b1] => (u32::from(*b0) << 8) | u32::from(*b1),
            [b0, b1, b2] => (u32::from(*b0) << 16) | (u32::from(*b1) << 8) | u32::from(*b2),
            [b0, b1, b2, b3] => u32::from_be_bytes([*b0, *b1, *b2, *b3]),
            _ => unreachable!(),
        };
        self.current_ptr = new_offset;
        Ok(value)
    }

    #[inline(always)]
    fn decode_uint32(&mut self, size: usize) -> DecodeResult<u32> {
        self.read_u32_be(size, "u32")
    }

    #[inline(always)]
    fn decode_uint16(&mut self, size: usize) -> DecodeResult<u16> {
        if size > 2 {
            return Err(self.invalid_db_error(&format!("u16 of size {size}")));
        }
        let new_offset = self
            .current_ptr
            .checked_add(size)
            .filter(|&offset| offset <= self.buf.len())
            .ok_or_else(|| self.invalid_db_error(&format!("u16 of size {}", size)))?;
        let bytes = self.slice(self.current_ptr, new_offset);
        let value = match bytes {
            [] => 0,
            [b0] => u16::from(*b0),
            [b0, b1] => u16::from_be_bytes([*b0, *b1]),
            _ => unreachable!(),
        };
        self.current_ptr = new_offset;
        Ok(value)
    }

    fn decode_int(&mut self, size: usize) -> DecodeResult<i32> {
        self.read_u32_be(size, "i32").map(|value| value as i32)
    }

    fn decode_map(&mut self, size: usize) -> Value<'_, 'de> {
        Value::Map(MapAccessor {
            de: self,
            count: size * 2,
        })
    }

    // Only a hint in debug builds. See MAXIMUM_DATA_STRUCTURE_DEPTH.
    #[cfg_attr(debug_assertions, inline)]
    #[cfg_attr(not(debug_assertions), inline(always))]
    fn decode_pointer(&mut self, size: usize) -> usize {
        // The five control bits are SSVVV. For a one-byte pointer, SS is
        // zero and VVV holds the high three bits of the target offset.
        debug_assert!(size < 32);
        let p = self.current_ptr;
        let len = self.buf.len();
        if size < 8 && p < len {
            self.current_ptr = p + 1;
            // SAFETY: `p < self.buf.len()`.
            return (size << 8) | usize::from(unsafe { *self.buf.get_unchecked(p) });
        }

        let pointer_size = (size >> 3) + 1;
        let new_offset = match p.checked_add(pointer_size) {
            Some(offset) if offset <= len => offset,
            _ => {
                // Clamp to the end of the buffer so the next decode step fails
                // with a normal bounds error instead of panicking here.
                self.current_ptr = len;
                return len;
            }
        };
        let pointer_bytes = self.slice(p, new_offset);
        self.current_ptr = new_offset;

        match pointer_size {
            2 => {
                (((size & 0x7) << 16)
                    | (usize::from(pointer_bytes[0]) << 8)
                    | usize::from(pointer_bytes[1]))
                    + 2048
            }
            3 => {
                (((size & 0x7) << 24)
                    | (usize::from(pointer_bytes[0]) << 16)
                    | (usize::from(pointer_bytes[1]) << 8)
                    | usize::from(pointer_bytes[2]))
                    + 526_336
            }
            _ => {
                (usize::from(pointer_bytes[0]) << 24)
                    | (usize::from(pointer_bytes[1]) << 16)
                    | (usize::from(pointer_bytes[2]) << 8)
                    | usize::from(pointer_bytes[3])
            }
        }
    }

    #[inline(always)]
    fn decode_string(&mut self, size: usize) -> DecodeResult<&'de str> {
        let start = self.current_ptr;
        let new_offset = self.checked_offset(size, "string")?;
        self.current_ptr = new_offset;
        if cfg!(feature = "unsafe-str-decode") && self.state & METADATA_MASK == 0 {
            let bytes = self.slice(start, new_offset);
            // SAFETY: With `unsafe-str-decode`, the caller guarantees that all
            // data-section strings are valid UTF-8. Metadata strings are always
            // validated below.
            return Ok(unsafe { std::str::from_utf8_unchecked(bytes) });
        }
        // SAFETY: `checked_offset` proved `start + size == new_offset <= self.buf.len()`.
        unsafe { utf8::str_from_buf(self.buf, start, size) }
            .ok_or_else(|| self.invalid_db_error("invalid UTF-8 in string"))
    }

    /// Converts string bytes to `str`, or returns `None` for invalid UTF-8.
    ///
    /// With `unsafe-str-decode`, data-section strings skip the UTF-8 check.
    /// Metadata strings are always checked: `Reader::from_source()` decodes
    /// them before `Reader::verify()` can check the database. The flag test
    /// only exists in builds with the feature.
    #[inline(always)]
    fn string_from_bytes(&self, bytes: &'de [u8]) -> Option<&'de str> {
        if cfg!(feature = "unsafe-str-decode") && self.state & METADATA_MASK == 0 {
            // SAFETY: With `unsafe-str-decode`, the caller guarantees that all
            // data-section strings are valid UTF-8.
            return Some(unsafe { std::str::from_utf8_unchecked(bytes) });
        }
        utf8::str_from_bytes(bytes)
    }

    // ========== Navigation methods for path decoding and verification ==========

    /// Peeks at the type and size without consuming it.
    /// Returns (size, type_num) and restores the position.
    pub(crate) fn peek_type(&mut self) -> DecodeResult<(usize, usize)> {
        let saved_ptr = self.current_ptr;
        let result = self.size_and_type_following_pointers();
        self.current_ptr = saved_ptr;
        result
    }

    /// Consumes a map or array header in one pass, following a pointer if needed.
    pub(crate) fn consume_container_header(&mut self) -> DecodeResult<(usize, usize)> {
        let (size, type_num) = self.size_and_type_following_pointers()?;
        if type_num == TYPE_MAP || type_num == TYPE_ARRAY {
            self.reserve_container_values(size, type_num)?;
        }
        Ok((size, type_num))
    }

    /// Gets size and type, following any pointers.
    fn size_and_type_following_pointers(&mut self) -> DecodeResult<(usize, usize)> {
        let (size, type_num) = self.size_and_type()?;
        if type_num != TYPE_POINTER {
            return Ok((size, type_num));
        }

        self.current_ptr = self.decode_pointer(size);
        let (size, type_num) = self.size_and_type()?;
        if type_num == TYPE_POINTER {
            return Err(self.invalid_db_error("pointer points to another pointer"));
        }

        Ok((size, type_num))
    }

    #[inline(always)]
    fn decode_direct<T, F>(
        &mut self,
        expected_type: usize,
        label: &str,
        decode: F,
    ) -> DecodeResult<T>
    where
        F: FnOnce(&mut Self, usize) -> DecodeResult<T>,
    {
        self.decode_direct_or(expected_type, decode, |de, _, actual| {
            Err(de.type_mismatch(label, actual))
        })
    }

    /// Follow at most one pointer and let the caller handle a different stored type.
    #[inline(always)]
    fn decode_direct_or<T, F, M>(
        &mut self,
        expected_type: usize,
        decode: F,
        mismatch: M,
    ) -> DecodeResult<T>
    where
        F: FnOnce(&mut Self, usize) -> DecodeResult<T>,
        M: FnOnce(&mut Self, usize, usize) -> DecodeResult<T>,
    {
        let (size, type_num) = self.size_and_type()?;
        let (header, continuation) = if type_num == TYPE_POINTER {
            let target = self.decode_pointer(size);
            let saved_ptr = self.current_ptr;
            self.current_ptr = target;
            if let Err(error) = self.enter_nested() {
                self.current_ptr = saved_ptr;
                return Err(error);
            }
            (self.size_and_type(), Some(saved_ptr))
        } else {
            (Ok((size, type_num)), None)
        };

        // Share the payload call and restore the cursor even if the target is invalid.
        let result = match header {
            Ok((size, actual)) if actual == expected_type => decode(self, size),
            Ok((_, TYPE_POINTER)) => {
                Err(self.invalid_db_error("pointer points to another pointer"))
            }
            Ok((size, actual)) => mismatch(self, size, actual),
            Err(error) => Err(error),
        };
        if let Some(saved_ptr) = continuation {
            self.exit_nested();
            self.current_ptr = saved_ptr;
        }
        result
    }

    #[inline(always)]
    fn read_string_bytes(&mut self, size: usize) -> DecodeResult<&'de [u8]> {
        let new_offset = self
            .current_ptr
            .checked_add(size)
            .ok_or_else(|| self.invalid_db_error("string length exceeds buffer"))?;
        if new_offset > self.buf.len() {
            return Err(self.invalid_db_error("string length exceeds buffer"));
        }
        let bytes = self.slice(self.current_ptr, new_offset);
        self.current_ptr = new_offset;
        Ok(bytes)
    }

    /// Read a key for path navigation or a dynamic map. Charge the full
    /// payload even if the caller only compares or ignores the bytes.
    #[inline]
    pub(crate) fn read_str_as_bytes(&mut self) -> DecodeResult<&'de [u8]> {
        self.read_key_bytes(KeyKind::Dynamic)
    }

    #[cfg_attr(debug_assertions, inline)]
    #[cfg_attr(not(debug_assertions), inline(always))]
    fn read_key_bytes(&mut self, kind: KeyKind) -> DecodeResult<&'de [u8]> {
        let ctrl = self.eat_byte()?;
        match usize::from(ctrl >> 5) {
            TYPE_STRING => self.read_key_payload(ctrl, kind),
            TYPE_POINTER => {
                let target = self.decode_pointer(usize::from(ctrl & 0x1f));
                let continuation = self.current_ptr;
                self.current_ptr = target;
                let result = match self.eat_byte() {
                    Ok(ctrl) if usize::from(ctrl >> 5) == TYPE_STRING => {
                        self.read_key_payload(ctrl, kind)
                    }
                    Ok(_) => Err(self.map_key_target_error(target, continuation)),
                    Err(error) => Err(error),
                };
                self.current_ptr = continuation;
                result
            }
            type_num => Err(self.map_key_ctrl_error(type_num)),
        }
    }

    #[inline(always)]
    fn read_key_payload(&mut self, ctrl: u8, kind: KeyKind) -> DecodeResult<&'de [u8]> {
        let size = self.size_from_ctrl_byte(ctrl, TYPE_STRING)?;
        if kind != KeyKind::Dynamic {
            self.count_identifier_payload(size)?;
        } else {
            self.count_payload(size)?;
        }
        let bytes = self.read_string_bytes(size)?;
        // A catch-all variant must not hide a malformed name.
        if kind == KeyKind::Variant && !is_ascii(bytes) && std::str::from_utf8(bytes).is_err() {
            return Err(self.invalid_db_error("invalid UTF-8 in enum name"));
        }
        Ok(bytes)
    }

    // Use the general header parser as the reference for key decoding.
    #[cfg(test)]
    fn read_reference_key(&mut self) -> DecodeResult<&'de [u8]> {
        let kind = usize::from(self.eat_byte()? >> 5);
        if kind != TYPE_POINTER && kind != TYPE_STRING {
            return Err(self.map_key_ctrl_error(kind));
        }
        self.current_ptr -= 1;
        let (size, kind) = self.size_and_type()?;
        if kind == TYPE_STRING {
            self.count_payload(size)?;
            return self.read_string_bytes(size);
        }
        let target = self.decode_pointer(size);
        let continuation = self.current_ptr;
        self.current_ptr = target;
        let result = (|| {
            if usize::from(self.eat_byte()? >> 5) != TYPE_STRING {
                return Err(self.map_key_target_error(target, continuation));
            }
            self.current_ptr = target;
            let (size, _) = self.size_and_type()?;
            self.count_payload(size)?;
            self.read_string_bytes(size)
        })();
        self.current_ptr = continuation;
        result
    }

    /// Fast-path identifier decoding:
    /// - Returns `Ok(Some(bytes))` and consumes the identifier when it is a string.
    /// - Returns `Ok(None)` and restores `current_ptr` when the next value is not a string.
    /// - Returns `Err` for malformed pointer chains or invalid string lengths.
    #[inline(always)]
    fn try_read_identifier_bytes(&mut self) -> DecodeResult<Option<&'de [u8]>> {
        let saved_ptr = self.current_ptr;
        let (size, type_num) = self.size_and_type()?;
        match type_num {
            TYPE_STRING => {
                self.count_identifier_payload(size)?;
                self.read_string_bytes(size).map(Some)
            }
            TYPE_POINTER => {
                let new_ptr = self.decode_pointer(size);
                let after_pointer = self.current_ptr;
                self.current_ptr = new_ptr;
                let result = match self.size_and_type() {
                    Ok((_, TYPE_POINTER)) => {
                        Err(self.invalid_db_error("pointer points to another pointer"))
                    }
                    Ok((size, TYPE_STRING)) => self
                        .count_identifier_payload(size)
                        .and_then(|()| self.read_string_bytes(size))
                        .map(Some),
                    Ok(_) => Ok(None),
                    Err(error) => Err(error),
                };
                // The caller retries a non-string with the general decoder.
                self.current_ptr = if matches!(result, Ok(None)) {
                    saved_ptr
                } else {
                    after_pointer
                };
                result
            }
            _ => {
                self.current_ptr = saved_ptr;
                Ok(None)
            }
        }
    }

    /// Skips the current encoded value without expanding pointer targets.
    #[inline]
    pub(crate) fn skip_value(&mut self) -> DecodeResult<()> {
        self.skip_value_with_depth(0)
    }

    // Only a hint in debug builds. See MAXIMUM_DATA_STRUCTURE_DEPTH.
    #[cfg_attr(debug_assertions, inline)]
    #[cfg_attr(not(debug_assertions), inline(always))]
    fn skip_value_with_depth(&mut self, skip_depth: u16) -> DecodeResult<()> {
        let ctrl = self.eat_byte()?;
        let len = usize::from(INLINE_PAYLOAD_LEN[usize::from(ctrl)]);
        if len != NO_INLINE_LEN && len <= self.buf.len() - self.current_ptr {
            self.current_ptr += len;
            return Ok(());
        }
        // This also reports the error for a payload that passes the end.
        self.skip_value_slow(ctrl, usize::from(ctrl >> 5), skip_depth)
    }

    fn skip_value_slow(
        &mut self,
        ctrl_byte: u8,
        mut type_num: usize,
        skip_depth: u16,
    ) -> DecodeResult<()> {
        if type_num == TYPE_EXTENDED {
            type_num = self.extended_type()?;
        }
        let size = self.size_from_ctrl_byte(ctrl_byte, type_num)?;
        self.skip_value_inner(size, type_num, skip_depth)
    }

    /// Skips the current value and validates any referenced pointer targets.
    pub(crate) fn skip_value_for_verification(
        &mut self,
        state: &mut VerificationState,
    ) -> DecodeResult<()> {
        let offset = self.current_ptr;
        let key = VerificationState::key(offset)?;
        // A root starts at depth zero, and a cached height always fits there
        // because it was validated at some depth of at least zero.
        if state.validated.contains_key(&key) {
            return Ok(());
        }
        if !state.active.insert(offset) {
            return Err(
                self.invalid_db_error(&format!("cyclic data pointer references offset {offset}"))
            );
        }

        state.deepest = 0;
        let result: DecodeResult<usize> = (|| {
            let (size, type_num) = self.size_and_type()?;
            self.skip_value_inner_for_verification(size, type_num, 0, state)?;
            self.validate_skip_end()?;
            Ok(type_num)
        })();

        state.active.remove(&offset);
        let type_num = result?;
        // A root may be a pointer, but a pointer target may not. Don't cache a
        // root pointer, so a later pointer to it still fails the pointer-chain
        // check in `verify_pointer_target`.
        if type_num != TYPE_POINTER {
            state.validated.insert(key, state.deepest);
        }
        Ok(())
    }

    #[inline(always)]
    pub(crate) fn validate_skip_end(&mut self) -> DecodeResult<()> {
        if self.current_ptr > self.buf.len() {
            return Err(self.invalid_db_error("skipped value extends beyond buffer"));
        }
        Ok(())
    }

    #[inline(always)]
    fn check_skip_depth(&self, skip_depth: u16) -> DecodeResult<u16> {
        if skip_depth == MAXIMUM_SKIPPED_DATA_STRUCTURE_DEPTH {
            return self.skip_depth_error();
        }
        Ok(skip_depth + 1)
    }

    #[cold]
    fn skip_depth_error(&self) -> DecodeResult<u16> {
        Self::skip_depth_error_at(self.current_ptr)
    }

    #[cold]
    #[inline(never)]
    fn skip_depth_error_at<T>(offset: usize) -> DecodeResult<T> {
        Err(MaxMindDbError::invalid_database_at(
            "exceeded maximum data structure depth; database is likely corrupt",
            offset,
        )
        .into())
    }

    #[inline(always)]
    fn skip_value_inner(
        &mut self,
        size: usize,
        type_num: usize,
        skip_depth: u16,
    ) -> DecodeResult<()> {
        // Headers and scalar payloads validate every cursor advance. A
        // successful recursive skip therefore already guarantees that the
        // cursor remains within the decoder limit.
        match type_num {
            TYPE_POINTER => {
                // The pointer token is the complete skipped value. Its target
                // is not materialized, so following it would only amplify work
                // the destination did not request. Full database verification
                // still validates referenced targets.
                let pointer_size = ((size >> 3) & 0x3) + 1;
                self.skip_bytes(pointer_size, "pointer")
            }
            TYPE_STRING | TYPE_BYTES => {
                // String or Bytes - skip size bytes
                let label = if type_num == TYPE_STRING {
                    "string"
                } else {
                    "bytes"
                };
                self.skip_bytes(size, label)
            }
            TYPE_DOUBLE => {
                // Double - must be exactly 8 bytes
                if size != 8 {
                    return Err(self.invalid_db_error(&format!("double of size {size}")));
                }
                self.skip_bytes(size, "double")
            }
            TYPE_FLOAT => {
                // Float - must be exactly 4 bytes
                if size != 4 {
                    return Err(self.invalid_db_error(&format!("float of size {size}")));
                }
                self.skip_bytes(size, "float")
            }
            TYPE_UINT16 | TYPE_UINT32 | TYPE_INT32 | TYPE_UINT64 | TYPE_UINT128 => {
                // Numeric types - skip size bytes
                let label = match type_num {
                    TYPE_UINT16 => "u16",
                    TYPE_UINT32 => "u32",
                    TYPE_INT32 => "i32",
                    TYPE_UINT64 => "u64",
                    TYPE_UINT128 => "u128",
                    _ => unreachable!(),
                };
                let max_size = match type_num {
                    TYPE_UINT16 => 2,
                    TYPE_UINT32 | TYPE_INT32 => 4,
                    TYPE_UINT64 => 8,
                    TYPE_UINT128 => 16,
                    _ => unreachable!(),
                };
                if size > max_size {
                    return Err(self.invalid_db_error(&format!("{label} of size {size}")));
                }
                self.skip_bytes(size, label)
            }
            TYPE_BOOL => {
                // Boolean - size field IS the value, no data bytes to skip
                self.decode_bool(size).map(|_| ())
            }
            TYPE_MAP => {
                // Map - skip size key-value pairs
                self.reserve_container_values(size, TYPE_MAP)?;
                let child_depth = self.check_skip_depth(skip_depth)?;
                self.skip_values::<true>(size, child_depth)
            }
            TYPE_ARRAY => {
                // Array - skip size elements
                self.reserve_container_values(size, TYPE_ARRAY)?;
                let child_depth = self.check_skip_depth(skip_depth)?;
                self.skip_values::<false>(size, child_depth)
            }
            u => Err(self.invalid_db_error(&format!("unknown data type: {u}"))),
        }
    }

    /// Skips `count` consecutive values, or `count` entries of a map, keeping
    /// the cursor in a local while `INLINE_PAYLOAD_LEN` covers them.
    #[inline]
    fn skip_values<const MAP: bool>(&mut self, count: usize, skip_depth: u16) -> DecodeResult<()> {
        let mut ptr = self.current_ptr;
        for _ in 0..count {
            if MAP {
                ptr = self.skip_value_at::<true>(ptr, skip_depth)?;
            }
            ptr = self.skip_value_at::<false>(ptr, skip_depth)?;
        }
        self.current_ptr = ptr;
        Ok(())
    }

    /// Skips the value at `ptr` and returns the position after it. Updates
    /// `current_ptr` only for a value that `INLINE_PAYLOAD_LEN` does not cover.
    // Only a hint in debug builds. See MAXIMUM_DATA_STRUCTURE_DEPTH.
    #[cfg_attr(debug_assertions, inline)]
    #[cfg_attr(not(debug_assertions), inline(always))]
    fn skip_value_at<const KEY: bool>(
        &mut self,
        ptr: usize,
        skip_depth: u16,
    ) -> DecodeResult<usize> {
        if let Some(&ctrl) = self.buf.get(ptr) {
            let remaining = self.buf.len() - ptr;
            if KEY {
                // Most keys are pointers that take two or three bytes with the
                // control byte. A predicted branch to a constant advance avoids
                // waiting for `ctrl`. Match on the kind before the bounds, so an
                // inline key costs only two compares.
                match ctrl >> 3 {
                    0b00100 if remaining >= 2 => return Ok(ptr + 2),
                    0b00101 if remaining >= 3 => return Ok(ptr + 3),
                    _ => {}
                }
            }
            let len = usize::from(INLINE_PAYLOAD_LEN[usize::from(ctrl)]);
            if len != NO_INLINE_LEN && len < remaining {
                return Ok(ptr + 1 + len);
            }
        }
        self.current_ptr = ptr;
        self.skip_value_with_depth(skip_depth)?;
        Ok(self.current_ptr)
    }

    /// Verifies the current value at `skip_depth`, raising `state.deepest` to
    /// the deepest skip depth the value reaches. Maps, arrays and pointers,
    /// even empty ones, reach one level below `skip_depth`; scalars add none.
    /// A verified pointer target's height is the depth it reached minus the
    /// depth it started at. A value at depth `d` with height `h` fits the skip
    /// limit exactly when `d + h <= MAXIMUM_SKIPPED_DATA_STRUCTURE_DEPTH`, so a
    /// cached target can be rechecked at a new depth without traversing it.
    fn skip_value_inner_for_verification(
        &mut self,
        size: usize,
        type_num: usize,
        skip_depth: u16,
        state: &mut VerificationState,
    ) -> DecodeResult<()> {
        // Charge every visited value, including inline children and pointers
        // to cached targets, before traversal. Headers take constant work.
        state.charge(1, self.current_ptr)?;
        match type_num {
            TYPE_STRING => {
                let end = self.checked_offset(size, "string")?;
                state.charge(size, self.current_ptr)?;
                let bytes = self.slice(self.current_ptr, end);
                self.current_ptr = end;
                std::str::from_utf8(bytes)
                    .map(|_| ())
                    .map_err(|_| self.invalid_db_error("invalid UTF-8 in string"))
            }
            TYPE_POINTER => {
                let target = self.decode_pointer(size);
                let child_depth = self.check_skip_depth(skip_depth)?;
                self.verify_pointer_target(target, child_depth, state)
            }
            TYPE_MAP => {
                let child_depth = self.check_skip_depth(skip_depth)?;
                state.deepest = state.deepest.max(child_depth);
                for _ in 0..size {
                    self.verify_map_key(child_depth, state)?;
                    self.skip_value_with_verification(child_depth, state)?;
                }
                self.validate_skip_end()
            }
            TYPE_ARRAY => {
                let child_depth = self.check_skip_depth(skip_depth)?;
                state.deepest = state.deepest.max(child_depth);
                for _ in 0..size {
                    self.skip_value_with_verification(child_depth, state)?;
                }
                self.validate_skip_end()
            }
            _ => self.skip_value_inner(size, type_num, skip_depth),
        }
    }

    /// Verifies a map key, which must be a string, either inline or behind
    /// one pointer. The type is checked before any size bytes are read, so a
    /// non-string key reports its type even when its size is truncated.
    fn verify_map_key(
        &mut self,
        skip_depth: u16,
        state: &mut VerificationState,
    ) -> DecodeResult<()> {
        let ctrl_byte = self.eat_byte()?;
        let type_num = usize::from(ctrl_byte >> 5);
        if type_num != TYPE_STRING && type_num != TYPE_POINTER {
            return Err(self.map_key_ctrl_error(type_num));
        }
        let size = self.size_from_ctrl_byte(ctrl_byte, type_num)?;
        match type_num {
            TYPE_STRING => {
                self.skip_value_inner_for_verification(size, type_num, skip_depth, state)
            }
            // The only other type that reaches here is a pointer.
            _ => {
                state.charge(1, self.current_ptr)?;
                let target = self.decode_pointer(size);
                let child_depth = self.check_skip_depth(skip_depth)?;
                // Check the target's type before the cache lookup. The same
                // target may already be validated as a non-key value.
                let continuation = self.current_ptr;
                self.current_ptr = target;
                // Only the type matters here, so a string target costs one
                // control byte. Other targets take the cold path for the error.
                let checked = match self.eat_byte() {
                    Ok(ctrl) if usize::from(ctrl >> 5) == TYPE_STRING => Ok(()),
                    Ok(_) => Err(self.map_key_target_error(target, continuation)),
                    Err(error) => Err(error),
                };
                self.current_ptr = continuation;
                checked?;
                self.verify_pointer_target(target, child_depth, state)
            }
        }
    }

    /// Builds the error for a key pointer whose target is not a string. A
    /// pointer chain is reported just past the target's control byte, and an
    /// unknown type just past its size bytes, as for value pointers, since the
    /// target itself is invalid.
    /// A known non-string type points just past the key pointer, inside the
    /// map that misuses a valid value as a key. Only the target's type is
    /// read, so a truncated size does not hide the type error. A truncated
    /// extended type keeps the bounds error's own offset.
    #[cold]
    #[inline(never)]
    fn map_key_target_error(&mut self, target: usize, continuation: usize) -> DecoderError {
        self.current_ptr = target;
        let error = match self.target_type() {
            Ok(TYPE_POINTER) => self.invalid_db_error("pointer points to another pointer"),
            Ok(type_num) if is_known_type(type_num) => {
                self.current_ptr = continuation;
                self.map_key_type_error(type_num)
            }
            // Read the size bytes too, so the error matches a value pointer
            // to the same target.
            Ok(_) => {
                self.current_ptr = target;
                match self.size_and_type() {
                    Ok((_, type_num)) => self.map_key_type_error(type_num),
                    Err(error) => error,
                }
            }
            Err(error) => error,
        };
        self.current_ptr = continuation;
        error
    }

    /// Reads the type at the cursor without its size bytes.
    #[cold]
    #[inline(never)]
    fn target_type(&mut self) -> DecodeResult<usize> {
        let type_num = usize::from(self.eat_byte()? >> 5);
        if type_num == TYPE_EXTENDED {
            return self.extended_type();
        }
        Ok(type_num)
    }

    /// Builds the error for an inline key that is neither a string nor a
    /// pointer, reading the extended type byte if there is one.
    #[cold]
    #[inline(never)]
    fn map_key_ctrl_error(&mut self, type_num: usize) -> DecoderError {
        if type_num != TYPE_EXTENDED {
            return self.map_key_type_error(type_num);
        }
        match self.extended_type() {
            Ok(kind) => self.map_key_type_error(kind),
            Err(error) => error,
        }
    }

    #[cold]
    #[inline(never)]
    fn map_key_type_error(&self, type_num: usize) -> DecoderError {
        // Strings are valid keys, and pointer keys take their own path, so
        // neither type reaches this function.
        debug_assert!(type_num != TYPE_STRING && type_num != TYPE_POINTER);
        if is_known_type(type_num) {
            self.invalid_db_error(&format!("expected string map key, got type {type_num}"))
        } else {
            // Match the skip path's error for types this decoder doesn't know.
            self.invalid_db_error(&format!("unknown data type: {type_num}"))
        }
    }

    fn skip_value_with_verification(
        &mut self,
        skip_depth: u16,
        state: &mut VerificationState,
    ) -> DecodeResult<()> {
        let (size, type_num) = self.size_and_type()?;
        self.skip_value_inner_for_verification(size, type_num, skip_depth, state)
    }

    /// Verifies the pointer target at `skip_depth`, caching its height and
    /// raising `state.deepest` to the depth it reaches.
    fn verify_pointer_target(
        &mut self,
        target: usize,
        skip_depth: u16,
        state: &mut VerificationState,
    ) -> DecodeResult<()> {
        let key = VerificationState::key(target)?;
        if let Some(&height) = state.validated.get(&key) {
            // The target itself is valid, but it must also fit below the depth
            // at which this pointer reaches it. Without this check, the result
            // would depend on which reference verified the target first. The
            // cursor is already past the pointer, so report the target.
            let reached = u32::from(skip_depth) + u32::from(height);
            if reached > u32::from(MAXIMUM_SKIPPED_DATA_STRUCTURE_DEPTH) {
                return Self::skip_depth_error_at(target);
            }
            state.deepest = state.deepest.max(skip_depth + height);
            return Ok(());
        }
        if !state.active.insert(target) {
            return Err(
                self.invalid_db_error(&format!("cyclic data pointer references offset {target}"))
            );
        }

        // Measure the target on its own, then fold its depth back into the
        // value that points to it.
        let outer_deepest = state.deepest;
        state.deepest = skip_depth;
        let continuation = self.current_ptr;
        self.current_ptr = target;
        let result = (|| {
            let (size, type_num) = self.size_and_type()?;
            if type_num == TYPE_POINTER {
                return Err(self.invalid_db_error("pointer points to another pointer"));
            }
            self.skip_value_inner_for_verification(size, type_num, skip_depth, state)?;
            self.validate_skip_end()
        })();
        self.current_ptr = continuation;

        state.active.remove(&target);
        result?;
        state.validated.insert(key, state.deepest - skip_depth);
        state.deepest = state.deepest.max(outer_deepest);
        Ok(())
    }
}

fn is_known_type(type_num: usize) -> bool {
    matches!(type_num, TYPE_POINTER..=TYPE_ARRAY | TYPE_BOOL | TYPE_FLOAT)
}

// Keep successful scalar and visitor results small by boxing the error.
// Public reader methods return the original error after decoding finishes.
pub(crate) type DecoderError = Box<MaxMindDbError>;

pub type DecodeResult<T> = Result<T, DecoderError>;

/// Exposes a MaxMind DB string as borrowed bytes without checking UTF-8.
///
/// Use this in a language binding that validates UTF-8 while constructing
/// a string in another runtime. The adapter must reject invalid sequences
/// if the target runtime would silently replace them. This helper never
/// constructs a Rust `str` from unvalidated bytes.
///
/// # Distinguishing strings from byte strings
///
/// For a string, implement [`Visitor::visit_newtype_struct`] and call
/// [`Deserializer::deserialize_bytes`] on the nested deserializer. It calls
/// [`Visitor::visit_borrowed_bytes`] for any `deserialize_*` method.
/// For a MaxMind DB bytes value, the outer visitor receives
/// [`Visitor::visit_borrowed_bytes`] directly.
///
/// # Nested values
///
/// Call this helper again from the [`DeserializeSeed`] for each map value
/// or array element. Otherwise, nested strings use the usual Rust string
/// decoder, including `unsafe-str-decode` if enabled. To read map keys as
/// unvalidated bytes, use [`Deserializer::deserialize_identifier`].
///
/// Pointers preserve the selected mode. All values share the limits of
/// the enclosing [`crate::LookupResult::decode()`] operation. Other Serde
/// deserializers may treat the request as an ordinary newtype struct.
pub fn deserialize_any_with_raw_strings<'de, D, V>(
    deserializer: D,
    visitor: V,
) -> Result<V::Value, D::Error>
where
    D: Deserializer<'de>,
    V: Visitor<'de>,
{
    deserializer.deserialize_newtype_struct(RAW_STRINGS_NEWTYPE, visitor)
}

impl<'de: 'a, 'a> de::Deserializer<'de> for &'a mut Decoder<'de> {
    type Error = DecoderError;

    fn deserialize_any<V>(self, visitor: V) -> DecodeResult<V::Value>
    where
        V: Visitor<'de>,
    {
        self.decode_any(visitor)
    }

    fn deserialize_option<V>(self, visitor: V) -> DecodeResult<V::Value>
    where
        V: Visitor<'de>,
    {
        visitor.visit_some(self)
    }

    deserialize_direct_scalar!(deserialize_bool, TYPE_BOOL, "bool", visit_bool, decode_bool);

    deserialize_direct_scalar!(
        deserialize_u16,
        TYPE_UINT16,
        "u16",
        visit_u16,
        decode_uint16
    );

    deserialize_direct_scalar!(
        deserialize_u32,
        TYPE_UINT32,
        "u32",
        visit_u32,
        decode_uint32,
        TYPE_UINT16 => decode_uint16
    );

    deserialize_direct_scalar!(
        deserialize_u64,
        TYPE_UINT64,
        "u64",
        visit_u64,
        decode_uint64,
        TYPE_UINT16 => decode_uint16,
        TYPE_UINT32 => decode_uint32
    );

    deserialize_direct_scalar!(
        deserialize_u128,
        TYPE_UINT128,
        "u128",
        visit_u128,
        decode_uint128,
        TYPE_UINT16 => decode_uint16,
        TYPE_UINT32 => decode_uint32,
        TYPE_UINT64 => decode_uint64
    );

    deserialize_direct_scalar!(
        deserialize_i32,
        TYPE_INT32,
        "i32",
        visit_i32,
        decode_int,
        TYPE_UINT16 => decode_uint16
    );

    deserialize_direct_scalar!(
        deserialize_f32,
        TYPE_FLOAT,
        "float",
        visit_f32,
        decode_float
    );

    deserialize_direct_scalar!(
        deserialize_f64,
        TYPE_DOUBLE,
        "double",
        visit_f64,
        decode_double,
        TYPE_FLOAT => decode_float
    );

    deserialize_direct_payload!(
        deserialize_str,
        TYPE_STRING,
        "string",
        visit_borrowed_str,
        decode_string
    );

    fn deserialize_string<V>(self, visitor: V) -> DecodeResult<V::Value>
    where
        V: Visitor<'de>,
    {
        self.deserialize_str(visitor)
    }

    deserialize_direct_payload!(
        deserialize_bytes,
        TYPE_BYTES,
        "bytes",
        visit_borrowed_bytes,
        decode_bytes
    );

    fn deserialize_byte_buf<V>(self, visitor: V) -> DecodeResult<V::Value>
    where
        V: Visitor<'de>,
    {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_seq<V>(self, visitor: V) -> DecodeResult<V::Value>
    where
        V: Visitor<'de>,
    {
        self.decode_direct(TYPE_ARRAY, "array", |de, size| {
            de.reserve_container_values(size, TYPE_ARRAY)?;
            de.enter_nested()?;
            let res = visitor.visit_seq(ArrayAccess { de, count: size });
            de.exit_nested();
            res
        })
    }

    fn deserialize_tuple<V>(self, len: usize, visitor: V) -> DecodeResult<V::Value>
    where
        V: Visitor<'de>,
    {
        self.deserialize_fixed_size_array(len, visitor)
    }

    fn deserialize_tuple_struct<V>(
        self,
        _name: &'static str,
        len: usize,
        visitor: V,
    ) -> DecodeResult<V::Value>
    where
        V: Visitor<'de>,
    {
        self.deserialize_fixed_size_array(len, visitor)
    }

    fn deserialize_map<V>(self, visitor: V) -> DecodeResult<V::Value>
    where
        V: Visitor<'de>,
    {
        self.deserialize_map_impl(visitor)
    }

    fn deserialize_struct<V>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> DecodeResult<V::Value>
    where
        V: Visitor<'de>,
    {
        self.deserialize_map_impl(visitor)
    }

    fn is_human_readable(&self) -> bool {
        false
    }

    fn deserialize_ignored_any<V>(self, visitor: V) -> DecodeResult<V::Value>
    where
        V: Visitor<'de>,
    {
        self.skip_value()?;
        visitor.visit_unit()
    }

    fn deserialize_enum<V>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> DecodeResult<V::Value>
    where
        V: Visitor<'de>,
    {
        self.activate_budget();
        // Only a single-entry map can carry a payload. An inline string
        // names a unit variant, so let the seed read its length once.
        // For other encodings, peek through any pointer to check for a map.
        let inline_string = self.current_ptr < self.buf.len()
            && usize::from(self.buf[self.current_ptr] >> 5) == TYPE_STRING;
        let kind = if inline_string {
            TYPE_STRING
        } else {
            self.peek_type()?.1
        };
        if kind == TYPE_BYTES {
            return Err(self.decode_error("expected a string or an index for a unit variant"));
        }
        if kind != TYPE_MAP {
            return visitor.visit_enum(UnitVariantAccess {
                de: self,
                is_name: kind == TYPE_STRING,
            });
        }

        self.decode_direct(TYPE_MAP, "map", |de, size| {
            if size != 1 {
                return Err(de.decode_error(&format!(
                    "expected a single-entry map for an enum variant, got a map with {size} entries"
                )));
            }
            de.reserve_container_values(size, TYPE_MAP)?;
            de.enter_nested()?;
            let res = visitor.visit_enum(MapVariantAccess { de });
            de.exit_nested();
            res
        })
    }

    fn deserialize_identifier<V>(self, visitor: V) -> DecodeResult<V::Value>
    where
        V: Visitor<'de>,
    {
        match self.try_read_identifier_bytes()? {
            Some(bytes) => visitor.visit_borrowed_bytes(bytes),
            None => self.decode_any(visitor),
        }
    }

    fn deserialize_newtype_struct<V>(self, name: &'static str, visitor: V) -> DecodeResult<V::Value>
    where
        V: Visitor<'de>,
    {
        if name == RAW_STRINGS_NEWTYPE {
            self.activate_budget();
            self.decode_any_impl::<true, V>(visitor)
        } else {
            self.activate_budget();
            visitor.visit_newtype_struct(self)
        }
    }

    forward_to_deserialize_any! {
        i8 i16 i64 i128 u8 char unit unit_struct
    }
}

impl<'de> Decoder<'de> {
    fn deserialize_map_impl<V>(&mut self, visitor: V) -> DecodeResult<V::Value>
    where
        V: Visitor<'de>,
    {
        self.decode_direct(TYPE_MAP, "map", |de, size| {
            de.reserve_container_values(size, TYPE_MAP)?;
            de.enter_nested()?;
            let res = visitor.visit_map(MapAccessor::<false> {
                de,
                count: size * 2,
            });
            de.exit_nested();
            res
        })
    }
}

struct ArrayAccess<'a, 'de: 'a> {
    de: &'a mut Decoder<'de>,
    count: usize,
}

// `SeqAccess` is provided to the `Visitor` to give it the ability to iterate
// through elements of the sequence.
impl<'de> SeqAccess<'de> for ArrayAccess<'_, 'de> {
    type Error = DecoderError;

    #[inline(always)]
    fn size_hint(&self) -> Option<usize> {
        // Never let a corrupt declared count drive an allocation larger than
        // the remaining encoded data can possibly fill.
        // Cursor advances are checked, so ordinary subtraction is sufficient.
        debug_assert!(self.de.current_ptr <= self.de.buf.len());
        Some(self.count.min(self.de.buf.len() - self.de.current_ptr))
    }

    #[inline]
    fn next_element_seed<T>(&mut self, seed: T) -> DecodeResult<Option<T::Value>>
    where
        T: DeserializeSeed<'de>,
    {
        // Check if there are no more elements.
        if self.count == 0 {
            if self.de.current_ptr > self.de.buf.len() {
                return Err(self
                    .de
                    .invalid_db_error("skipped value extends beyond buffer"));
            }
            return Ok(None);
        }
        self.count -= 1;

        // Deserialize an array element.
        seed.deserialize(&mut *self.de).map(Some)
    }
}

struct MapAccessor<'a, 'de: 'a, const BUDGETED: bool = false> {
    de: &'a mut Decoder<'de>,
    count: usize,
}

// `MapAccess` is provided to the `Visitor` to give it the ability to iterate
// through entries of the map.
impl<'de, const BUDGETED: bool> MapAccess<'de> for MapAccessor<'_, 'de, BUDGETED> {
    type Error = DecoderError;

    #[inline(always)]
    fn size_hint(&self) -> Option<usize> {
        // Each map entry needs at least one control byte for both key and value.
        // Cursor advances are checked, so ordinary subtraction is sufficient.
        debug_assert!(self.de.current_ptr <= self.de.buf.len());
        Some((self.count / 2).min((self.de.buf.len() - self.de.current_ptr) / 2))
    }

    #[inline]
    fn next_key_seed<K>(&mut self, seed: K) -> DecodeResult<Option<K::Value>>
    where
        K: DeserializeSeed<'de>,
    {
        // Check if there are no more entries.
        if self.count == 0 {
            if self.de.current_ptr > self.de.buf.len() {
                return Err(self
                    .de
                    .invalid_db_error("skipped value extends beyond buffer"));
            }
            return Ok(None);
        }
        self.count -= 1;

        let kind = if BUDGETED {
            KeyKind::Dynamic
        } else {
            KeyKind::Typed
        };
        self.de.deserialize_key(kind, seed).map(Some)
    }

    fn next_value_seed<V>(&mut self, seed: V) -> DecodeResult<V::Value>
    where
        V: DeserializeSeed<'de>,
    {
        // Check if there are no more entries.
        if self.count == 0 {
            return Err(self.de.decode_error("no more entries"));
        }
        self.count -= 1;

        // Deserialize a map value.
        seed.deserialize(&mut *self.de)
    }
}

/// Enum access for a variant encoded as a single value, usually a string.
/// Only unit variants can be encoded this way; there is no payload to read.
struct UnitVariantAccess<'a, 'de: 'a> {
    de: &'a mut Decoder<'de>,
    is_name: bool,
}

impl<'de> de::EnumAccess<'de> for UnitVariantAccess<'_, 'de> {
    type Error = DecoderError;
    type Variant = Self;

    fn variant_seed<V>(self, seed: V) -> DecodeResult<(V::Value, Self::Variant)>
    where
        V: DeserializeSeed<'de>,
    {
        let variant = if self.is_name {
            self.de.deserialize_key(KeyKind::Variant, seed)?
        } else {
            seed.deserialize(&mut *self.de)?
        };
        Ok((variant, self))
    }
}

impl UnitVariantAccess<'_, '_> {
    #[cold]
    #[inline(never)]
    fn data_variant_error(&self) -> DecoderError {
        self.de.decode_error(
            "expected a single-entry map for an enum variant with data, got a value with no payload",
        )
    }
}

impl<'de> de::VariantAccess<'de> for UnitVariantAccess<'_, 'de> {
    type Error = DecoderError;

    fn unit_variant(self) -> DecodeResult<()> {
        Ok(())
    }

    fn newtype_variant_seed<T>(self, _seed: T) -> DecodeResult<T::Value>
    where
        T: DeserializeSeed<'de>,
    {
        Err(self.data_variant_error())
    }

    fn tuple_variant<V>(self, _len: usize, _visitor: V) -> DecodeResult<V::Value>
    where
        V: Visitor<'de>,
    {
        Err(self.data_variant_error())
    }

    fn struct_variant<V>(
        self,
        _fields: &'static [&'static str],
        _visitor: V,
    ) -> DecodeResult<V::Value>
    where
        V: Visitor<'de>,
    {
        Err(self.data_variant_error())
    }
}

/// Enum access for a variant encoded as a single-entry map. The key names
/// the variant and the value holds its payload. The caller has already
/// checked the entry count, reserved both values, and entered the map.
struct MapVariantAccess<'a, 'de: 'a> {
    de: &'a mut Decoder<'de>,
}

impl<'de> de::EnumAccess<'de> for MapVariantAccess<'_, 'de> {
    type Error = DecoderError;
    type Variant = Self;

    fn variant_seed<V>(self, seed: V) -> DecodeResult<(V::Value, Self::Variant)>
    where
        V: DeserializeSeed<'de>,
    {
        let variant = self.de.deserialize_key(KeyKind::Variant, seed)?;
        Ok((variant, self))
    }
}

impl<'de> de::VariantAccess<'de> for MapVariantAccess<'_, 'de> {
    type Error = DecoderError;

    fn unit_variant(self) -> DecodeResult<()> {
        // MMDB has no null to use as a unit payload. Skip whatever value is
        // present so a `#[serde(other)]` variant can absorb an unknown data
        // variant from a newer database.
        self.de.skip_value()
    }

    fn newtype_variant_seed<T>(self, seed: T) -> DecodeResult<T::Value>
    where
        T: DeserializeSeed<'de>,
    {
        seed.deserialize(&mut *self.de)
    }

    fn tuple_variant<V>(self, len: usize, visitor: V) -> DecodeResult<V::Value>
    where
        V: Visitor<'de>,
    {
        self.de.deserialize_fixed_size_array(len, visitor)
    }

    fn struct_variant<V>(
        self,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> DecodeResult<V::Value>
    where
        V: Visitor<'de>,
    {
        de::Deserializer::deserialize_map(&mut *self.de, visitor)
    }
}

#[inline]
fn is_ascii(bytes: &[u8]) -> bool {
    utf8::is_ascii(bytes)
}

#[cfg(test)]
mod tests {
    use std::fmt;

    use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
    use serde::Deserialize;

    use crate::{deserialize_any_with_raw_strings, MaxMindDbError, Reader};

    use super::{DecodeResult, Decoder, VerificationState, TYPE_ARRAY, TYPE_MAP};

    #[derive(Debug, PartialEq)]
    enum RawValue<'de> {
        String(&'de [u8]),
        Bytes(&'de [u8]),
        Bool(bool),
        I32(i32),
        U16(u16),
        U32(u32),
        U64(u64),
        U128(u128),
        F32(f32),
        F64(f64),
        Array(Vec<RawValue<'de>>),
        Map(Vec<(Vec<u8>, RawValue<'de>)>),
    }

    impl<'de> Deserialize<'de> for RawValue<'de> {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: Deserializer<'de>,
        {
            RawValueSeed.deserialize(deserializer)
        }
    }

    struct RawValueSeed;

    impl<'de> DeserializeSeed<'de> for RawValueSeed {
        type Value = RawValue<'de>;

        fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: Deserializer<'de>,
        {
            deserialize_any_with_raw_strings(deserializer, RawValueVisitor)
        }
    }

    struct RawValueVisitor;

    impl<'de> Visitor<'de> for RawValueVisitor {
        type Value = RawValue<'de>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("an MMDB value")
        }

        fn visit_newtype_struct<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: Deserializer<'de>,
        {
            deserializer.deserialize_bytes(RawStringVisitor)
        }

        fn visit_borrowed_bytes<E>(self, bytes: &'de [u8]) -> Result<Self::Value, E> {
            Ok(RawValue::Bytes(bytes))
        }

        fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
            Ok(RawValue::Bool(value))
        }

        fn visit_i32<E>(self, value: i32) -> Result<Self::Value, E> {
            Ok(RawValue::I32(value))
        }

        fn visit_u16<E>(self, value: u16) -> Result<Self::Value, E> {
            Ok(RawValue::U16(value))
        }

        fn visit_u32<E>(self, value: u32) -> Result<Self::Value, E> {
            Ok(RawValue::U32(value))
        }

        fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
            Ok(RawValue::U64(value))
        }

        fn visit_u128<E>(self, value: u128) -> Result<Self::Value, E> {
            Ok(RawValue::U128(value))
        }

        fn visit_f32<E>(self, value: f32) -> Result<Self::Value, E> {
            Ok(RawValue::F32(value))
        }

        fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E> {
            Ok(RawValue::F64(value))
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut entries = Vec::with_capacity(map.size_hint().unwrap_or(0));
            while let Some(key) = map.next_key_seed(RawIdentifierSeed)? {
                let value = map.next_value_seed(RawValueSeed)?;
                entries.push((key, value));
            }
            Ok(RawValue::Map(entries))
        }

        fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut values = Vec::with_capacity(sequence.size_hint().unwrap_or(0));
            while let Some(value) = sequence.next_element_seed(RawValueSeed)? {
                values.push(value);
            }
            Ok(RawValue::Array(values))
        }
    }

    struct RawStringVisitor;

    impl<'de> Visitor<'de> for RawStringVisitor {
        type Value = RawValue<'de>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("borrowed MMDB string bytes")
        }

        fn visit_borrowed_bytes<E>(self, bytes: &'de [u8]) -> Result<Self::Value, E> {
            Ok(RawValue::String(bytes))
        }
    }

    #[derive(Clone, Copy)]
    struct RawIdentifierSeed;

    impl<'de> DeserializeSeed<'de> for RawIdentifierSeed {
        type Value = Vec<u8>;

        fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: Deserializer<'de>,
        {
            deserializer.deserialize_identifier(RawIdentifierVisitor)
        }
    }

    struct RawIdentifierVisitor;

    impl<'de> Visitor<'de> for RawIdentifierVisitor {
        type Value = Vec<u8>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("borrowed MMDB map-key bytes")
        }

        fn visit_borrowed_bytes<E>(self, bytes: &'de [u8]) -> Result<Self::Value, E> {
            Ok(bytes.to_vec())
        }
    }

    struct AnyIdentifierSeed;

    impl<'de> DeserializeSeed<'de> for AnyIdentifierSeed {
        type Value = usize;

        fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: Deserializer<'de>,
        {
            deserializer.deserialize_any(AnyIdentifierVisitor)
        }
    }

    struct AnyIdentifierVisitor;

    impl<'de> Visitor<'de> for AnyIdentifierVisitor {
        type Value = usize;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("an MMDB map key")
        }

        fn visit_borrowed_str<E>(self, value: &'de str) -> Result<Self::Value, E> {
            Ok(value.len())
        }

        fn visit_borrowed_bytes<E>(self, value: &'de [u8]) -> Result<Self::Value, E> {
            Ok(value.len())
        }
    }

    #[derive(Debug, PartialEq)]
    struct AnyKeyMap(usize);

    struct AnyKeyMapVisitor;

    impl<'de> Visitor<'de> for AnyKeyMapVisitor {
        type Value = AnyKeyMap;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("an MMDB map")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut count = 0;
            while let Some(key_size) = map.next_key_seed(AnyIdentifierSeed)? {
                assert_eq!(key_size, 4096);
                map.next_value::<serde::de::IgnoredAny>()?;
                count += 1;
            }
            Ok(AnyKeyMap(count))
        }
    }

    #[allow(dead_code)]
    #[derive(Debug)]
    struct OwnedBytes(Vec<u8>);

    impl<'de> Deserialize<'de> for OwnedBytes {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: Deserializer<'de>,
        {
            deserializer.deserialize_byte_buf(OwnedBytesVisitor)
        }
    }

    struct OwnedBytesVisitor;

    impl<'de> Visitor<'de> for OwnedBytesVisitor {
        type Value = OwnedBytes;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("an MMDB byte value")
        }

        fn visit_borrowed_bytes<E>(self, value: &'de [u8]) -> Result<Self::Value, E> {
            Ok(OwnedBytes(value.to_vec()))
        }

        fn visit_byte_buf<E>(self, value: Vec<u8>) -> Result<Self::Value, E> {
            Ok(OwnedBytes(value))
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "too slow under Miri")]
    fn skip_fast_paths_match_the_general_parser() {
        fn skip_general(decoder: &mut Decoder<'_>) -> DecodeResult<()> {
            let (size, kind) = decoder.size_and_type()?;
            let children = match kind {
                TYPE_MAP => size * 2,
                TYPE_ARRAY => size,
                _ => return decoder.skip_value_inner(size, kind, 1),
            };
            // Walk containers here, so this shares no loop with the tested code.
            decoder.reserve_container_values(size, kind)?;
            (0..children).try_for_each(|_| skip_general(decoder))
        }

        for ctrl in 0..=u8::MAX {
            for filler in [0, 1, 0x40] {
                for len in 0..40 {
                    let mut value = vec![filler; len + 1];
                    value[0] = ctrl;
                    // The bytes under test stand alone, then are the value and the
                    // key of a one-entry map, and the only element of an array.
                    // Then they follow other children, including keys of each kind.
                    for prefix in [
                        &[][..],
                        &[0xe1, 0x40],
                        &[0xe1],
                        &[0x01, 0x04],
                        &[
                            0xe4, 0x20, 0, 0x40, 0x28, 0, 0, 0x40, 0x20, 0, 0x40, 0x41, b'a',
                        ],
                        &[0xe3, 0x28, 0, 0, 0x40, 0x20, 0, 0x40],
                        &[0x05, 0x04, 0x40, 0x40, 0x40, 0x40],
                    ] {
                        let buf = [prefix, &value].concat();
                        let mut fast = Decoder::new(&buf, 0);
                        let actual = fast.skip_value();

                        let mut general = Decoder::new(&buf, 0);
                        let expected = skip_general(&mut general);

                        assert_eq!(
                            actual.map_err(|e| e.to_string()),
                            expected.map_err(|e| e.to_string()),
                            "{buf:x?}"
                        );
                        assert_eq!(fast.current_ptr, general.current_ptr, "{buf:x?}");
                    }
                }
            }
        }
    }

    #[test]
    fn raw_string_mode_distinguishes_strings_from_bytes() {
        let mut string_decoder = Decoder::new(&[0x42, 0xff, 0xfe], 0);
        let string = RawValueSeed.deserialize(&mut string_decoder).unwrap();
        assert_eq!(string, RawValue::String(&[0xff, 0xfe]));

        let mut bytes_decoder = Decoder::new(&[0x82, 0xff, 0xfe], 0);
        let bytes = RawValueSeed.deserialize(&mut bytes_decoder).unwrap();
        assert_eq!(bytes, RawValue::Bytes(&[0xff, 0xfe]));
    }

    #[test]
    fn raw_string_mode_recurses_through_maps() {
        let encoded = [
            0xe2, // map with two entries
            0x44, b't', b'e', b'x', b't', // "text"
            0x41, 0xff, // invalid UTF-8 string value
            0x44, b'b', b'l', b'o', b'b', // "blob"
            0x81, 0xff, // byte value
        ];
        let mut decoder = Decoder::new(&encoded, 0);

        let value = RawValueSeed.deserialize(&mut decoder).unwrap();

        assert_eq!(
            value,
            RawValue::Map(vec![
                (b"text".to_vec(), RawValue::String(&[0xff])),
                (b"blob".to_vec(), RawValue::Bytes(&[0xff])),
            ])
        );
    }

    #[test]
    fn raw_string_mode_recurses_through_arrays_and_pointers() {
        let encoded_array = [
            0x02, 0x04, // array with two elements
            0x41, 0xff, // invalid UTF-8 string value
            0x81, 0xff, // byte value
        ];
        let mut array_decoder = Decoder::new(&encoded_array, 0);
        let array = RawValueSeed.deserialize(&mut array_decoder).unwrap();
        assert_eq!(
            array,
            RawValue::Array(vec![RawValue::String(&[0xff]), RawValue::Bytes(&[0xff]),])
        );

        let encoded_pointer = [
            0x20, 0x02, // pointer to offset two
            0x41, 0xff, // invalid UTF-8 string value
        ];
        let mut pointer_decoder = Decoder::new(&encoded_pointer, 0);
        let pointer = RawValueSeed.deserialize(&mut pointer_decoder).unwrap();
        assert_eq!(pointer, RawValue::String(&[0xff]));
    }

    #[test]
    fn raw_string_mode_restores_pointer_continuation_in_maps() {
        let encoded = [
            0xe2, // map with two entries
            0x41, b'a', // "a"
            0x20, 0x09, // pointer to the string at offset nine
            0x41, b'b', // "b"
            0x41, b'y', // "y"
            0x41, b'x', // pointed-to string "x"
        ];
        let mut decoder = Decoder::new(&encoded, 0);

        let value = RawValueSeed.deserialize(&mut decoder).unwrap();

        assert_eq!(
            value,
            RawValue::Map(vec![
                (b"a".to_vec(), RawValue::String(b"x")),
                (b"b".to_vec(), RawValue::String(b"y")),
            ])
        );
    }

    #[test]
    fn raw_string_mode_decodes_all_scalar_types() {
        let mut encoded = vec![0xe8]; // map with eight entries

        encoded.extend_from_slice(&[0x41, b'd', 0x68]);
        encoded.extend_from_slice(&1.5_f64.to_be_bytes());
        encoded.extend_from_slice(&[0x41, b's', 0xa2, 0x01, 0x02]);
        encoded.extend_from_slice(&[0x41, b'i', 0xc4, 0x01, 0x02, 0x03, 0x04]);
        encoded.extend_from_slice(&[0x41, b'n', 0x04, 0x01]);
        encoded.extend_from_slice(&(-2_i32).to_be_bytes());
        encoded.extend_from_slice(&[0x41, b'l', 0x08, 0x02]);
        encoded.extend_from_slice(&0x0102_0304_0506_0708_u64.to_be_bytes());
        encoded.extend_from_slice(&[0x41, b'x', 0x10, 0x03]);
        encoded.extend_from_slice(&0x0102_0304_0506_0708_1112_1314_1516_1718_u128.to_be_bytes());
        encoded.extend_from_slice(&[0x41, b'b', 0x01, 0x07]);
        encoded.extend_from_slice(&[0x41, b'f', 0x04, 0x08]);
        encoded.extend_from_slice(&2.5_f32.to_be_bytes());

        let mut decoder = Decoder::new(&encoded, 0);
        let value = RawValueSeed.deserialize(&mut decoder).unwrap();

        assert_eq!(
            value,
            RawValue::Map(vec![
                (b"d".to_vec(), RawValue::F64(1.5)),
                (b"s".to_vec(), RawValue::U16(0x0102)),
                (b"i".to_vec(), RawValue::U32(0x0102_0304)),
                (b"n".to_vec(), RawValue::I32(-2)),
                (b"l".to_vec(), RawValue::U64(0x0102_0304_0506_0708)),
                (
                    b"x".to_vec(),
                    RawValue::U128(0x0102_0304_0506_0708_1112_1314_1516_1718)
                ),
                (b"b".to_vec(), RawValue::Bool(true)),
                (b"f".to_vec(), RawValue::F32(2.5)),
            ])
        );
    }

    #[test]
    fn raw_string_mode_rejects_excessive_pointer_depth_and_unknown_types() {
        run_on_bounded_stack(|| {
            let mut cyclic_decoder = Decoder::new(&[0x20, 0x00], 0);
            let depth_err = RawValueSeed.deserialize(&mut cyclic_decoder).unwrap_err();
            assert!(depth_err
                .to_string()
                .contains("exceeded maximum data structure depth"));
        });

        let mut unknown_decoder = Decoder::new(&[0x00, 0x06], 0);
        let type_err = RawValueSeed.deserialize(&mut unknown_decoder).unwrap_err();
        assert!(type_err.to_string().contains("unknown data type: 13"));
    }

    #[test]
    fn extended_type_zero_is_not_a_map() {
        let msg = "invalid extended type byte 0";
        for buf in [&[0, 0][..], &[0xe1, 0, 0, 0x40]] {
            assert_invalid_database(verify_buffer(buf, &[0]), msg);
            assert_invalid_database(Decoder::new(buf, 0).skip_value(), msg);
        }
        // Only verification follows the skipped key pointer.
        let buf = &[0xe1, 0x20, 4, 0x40, 0, 0];
        assert_invalid_database(verify_buffer(buf, &[0]), msg);
        Decoder::new(buf, 0).skip_value().unwrap();
    }

    #[test]
    fn malformed_extended_types_return_errors_instead_of_overflowing() {
        for extended_type in 249..=u8::MAX {
            let encoded = [0x00, extended_type];
            let mut decoder = Decoder::new(&encoded, 0);
            let error = RawValueSeed.deserialize(&mut decoder).unwrap_err();

            assert!(matches!(*error, MaxMindDbError::InvalidDatabase { .. }));
            assert!(error.to_string().contains(&format!(
                "unknown data type: {}",
                u16::from(extended_type) + 7
            )));

            let mut typed_decoder = Decoder::new(&encoded, 0);
            let typed_error =
                <u32 as serde::Deserialize>::deserialize(&mut typed_decoder).unwrap_err();
            assert!(matches!(
                *typed_error,
                MaxMindDbError::InvalidDatabase { .. }
            ));
        }
    }

    #[test]
    fn nested_values_without_raw_opt_in_use_normal_string_decoding() {
        struct NestedNormalVisitor;

        impl<'de> Visitor<'de> for NestedNormalVisitor {
            type Value = &'de str;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("an MMDB map containing a string")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let Some(_key) = map.next_key_seed(RawIdentifierSeed)? else {
                    return Err(serde::de::Error::custom("expected one map entry"));
                };
                map.next_value::<&'de str>()
            }
        }

        let encoded = [
            0xe1, // map with one entry
            0x41, b'k', // "k"
            0x45, b'h', b'e', b'l', b'l', b'o', // "hello"
        ];
        let mut decoder = Decoder::new(&encoded, 0);
        let value = deserialize_any_with_raw_strings(&mut decoder, NestedNormalVisitor).unwrap();

        assert_eq!(value, "hello");
    }

    fn raw_map_value<'value, 'de>(
        value: &'value RawValue<'de>,
        key: &[u8],
    ) -> &'value RawValue<'de> {
        let RawValue::Map(entries) = value else {
            panic!("expected map, got {value:?}");
        };
        entries
            .iter()
            .find_map(|(entry_key, value)| (entry_key == key).then_some(value))
            .unwrap_or_else(|| panic!("missing map key {:?}", String::from_utf8_lossy(key)))
    }

    #[test]
    fn raw_string_mode_decodes_reader_lookup_results() {
        let reader = Reader::open_readfile("test-data/test-data/GeoIP2-City-Test.mmdb").unwrap();
        let lookup = reader.lookup("89.160.20.128".parse().unwrap()).unwrap();
        let value = lookup.decode::<RawValue<'_>>().unwrap().unwrap();

        let city = raw_map_value(&value, b"city");
        let city_names = raw_map_value(city, b"names");
        assert_eq!(
            raw_map_value(city_names, b"en"),
            &RawValue::String("Linköping".as_bytes())
        );

        let country = raw_map_value(&value, b"country");
        assert_eq!(
            raw_map_value(country, b"is_in_european_union"),
            &RawValue::Bool(true)
        );

        let location = raw_map_value(&value, b"location");
        assert_eq!(
            raw_map_value(location, b"accuracy_radius"),
            &RawValue::U16(76)
        );
        assert_eq!(
            raw_map_value(location, b"latitude"),
            &RawValue::F64(58.4167)
        );

        let subdivisions = raw_map_value(&value, b"subdivisions");
        let RawValue::Array(subdivisions) = subdivisions else {
            panic!("expected subdivisions array, got {subdivisions:?}");
        };
        assert!(!subdivisions.is_empty());
    }

    #[test]
    fn ordinary_string_decoding_remains_validated() {
        // The old handwritten visitor accepted visit_borrowed_str directly
        // and hid the missing visit_newtype_struct callback.
        #[derive(Debug, Deserialize, PartialEq)]
        struct Ordinary<'a>(&'a str);

        #[derive(Debug, Deserialize, PartialEq)]
        struct Owned(String);

        let mut valid_decoder = Decoder::new(&[0x45, b'h', b'e', b'l', b'l', b'o'], 0);
        assert_eq!(String::deserialize(&mut valid_decoder).unwrap(), "hello");

        let mut newtype_decoder = Decoder::new(&[0x45, b'h', b'e', b'l', b'l', b'o'], 0);
        assert_eq!(
            Ordinary::deserialize(&mut newtype_decoder).unwrap(),
            Ordinary("hello")
        );

        let mut owned_decoder = Decoder::new(&[0x45, b'h', b'e', b'l', b'l', b'o'], 0);
        assert_eq!(
            Owned::deserialize(&mut owned_decoder).unwrap(),
            Owned("hello".to_owned())
        );

        #[cfg(not(feature = "unsafe-str-decode"))]
        {
            let mut invalid_decoder = Decoder::new(&[0x41, 0xff], 0);
            let err = String::deserialize(&mut invalid_decoder).unwrap_err();
            assert!(err.to_string().contains("invalid UTF-8"));

            let mut invalid_decoder = Decoder::new(&[0x41, 0xff], 0);
            let err = Ordinary::deserialize(&mut invalid_decoder).unwrap_err();
            assert!(err.to_string().contains("invalid UTF-8"));

            let mut invalid_decoder = Decoder::new(&[0x41, 0xff], 0);
            let err = Owned::deserialize(&mut invalid_decoder).unwrap_err();
            assert!(err.to_string().contains("invalid UTF-8"));
        }
    }

    #[test]
    fn test_decoder_accepts_tuple_with_matching_length() {
        #[derive(Debug, serde::Deserialize)]
        struct TupleRecord {
            array: (u32, u32, u32),
        }

        #[derive(Debug, serde::Deserialize)]
        struct TupleStructRecord {
            array: TupleStruct,
        }

        #[derive(Debug, serde::Deserialize)]
        struct TupleStruct(u32, u32, u32);

        let reader =
            Reader::open_readfile("test-data/test-data/MaxMind-DB-test-decoder.mmdb").unwrap();
        let lookup = reader.lookup("1.1.1.0".parse().unwrap()).unwrap();

        let tuple = lookup.decode::<TupleRecord>().unwrap().unwrap();
        assert_eq!(tuple.array, (1, 2, 3));

        let tuple_struct = lookup.decode::<TupleStructRecord>().unwrap().unwrap();
        assert_eq!(tuple_struct.array.0, 1);
        assert_eq!(tuple_struct.array.1, 2);
        assert_eq!(tuple_struct.array.2, 3);
    }

    #[test]
    fn test_decoder_rejects_tuple_length_mismatch() {
        #[allow(dead_code)]
        #[derive(Debug, serde::Deserialize)]
        struct TupleRecord {
            array: (u32, u32),
        }

        #[allow(dead_code)]
        #[derive(Debug, serde::Deserialize)]
        struct TupleStructRecord {
            array: TupleStruct,
        }

        #[allow(dead_code)]
        #[derive(Debug, serde::Deserialize)]
        struct TupleStruct(u32, u32);

        let reader =
            Reader::open_readfile("test-data/test-data/MaxMind-DB-test-decoder.mmdb").unwrap();
        let lookup = reader.lookup("1.1.1.0".parse().unwrap()).unwrap();

        let tuple_err = lookup.decode::<TupleRecord>().unwrap_err();
        assert!(tuple_err
            .to_string()
            .contains("expected tuple of length 2, got array of length 3"));

        let tuple_struct_err = lookup.decode::<TupleStructRecord>().unwrap_err();
        assert!(tuple_struct_err
            .to_string()
            .contains("expected tuple of length 2, got array of length 3"));
    }

    #[test]
    fn test_skip_value_for_verification_rejects_truncated_pointer_payload() {
        let mut decoder = Decoder::new(&[0x28], 0);
        let err = decoder
            .skip_value_for_verification(&mut VerificationState::new(decoder.buf.len()))
            .unwrap_err();

        assert!(matches!(*err, MaxMindDbError::InvalidDatabase { .. }));
    }

    #[test]
    fn four_byte_pointers_ignore_low_control_bits() {
        for ctrl_byte in 0x38..=0x3f {
            let buf = [
                ctrl_byte, 0, 0, 0, 7, // four-byte pointer to offset seven
                0xa1, 42, // next inline uint16
                0xa1, 99, // pointed-to uint16
            ];
            let mut decoder = Decoder::new(&buf, 0);
            assert_eq!(u16::deserialize(&mut decoder).unwrap(), 99);
            assert_eq!(decoder.offset(), 5);
            assert_eq!(u16::deserialize(&mut decoder).unwrap(), 42);

            let mut decoder = Decoder::new(&buf, 0);
            assert_eq!(serde_json::Value::deserialize(&mut decoder).unwrap(), 99);
            assert_eq!(decoder.offset(), 5);
        }
    }

    #[test]
    fn four_byte_pointers_ignore_low_control_bits_in_keys_and_skips() {
        #[derive(Deserialize)]
        struct Record {
            a: u16,
        }

        for ctrl_byte in 0x38..=0x3f {
            let buf = [
                0xe2, // map with two entries
                ctrl_byte, 0, 0, 0, 15, // key: four-byte pointer to "a"
                0xa1, 42, // value: inline uint16
                0x41, b'x', // key: inline "x"
                ctrl_byte, 0, 0, 0, 17, // value: four-byte pointer to uint16
                0x41, b'a', // offset 15
                0xa1, 99, // offset 17
            ];

            // Read the key and skip the unknown field "x".
            let mut decoder = Decoder::new(&buf, 0);
            assert_eq!(Record::deserialize(&mut decoder).unwrap().a, 42);
            assert_eq!(decoder.offset(), 15);

            let mut decoder = Decoder::new(&buf, 1);
            let mut map = super::MapAccessor::<true> {
                de: &mut decoder,
                count: 2,
            };
            assert_eq!(map.next_key_seed(RawIdentifierSeed).unwrap().unwrap(), b"a");
            assert_eq!(decoder.offset(), 6);

            let mut decoder = Decoder::new(&buf, 0);
            decoder
                .skip_value_for_verification(&mut VerificationState::new(decoder.buf.len()))
                .unwrap();
            assert_eq!(decoder.offset(), 15);
        }
    }

    #[test]
    fn pointer_widths_preserve_offsets_and_decoder_limits() {
        let cases: &[(usize, &[u8], usize)] = &[
            (0x00, &[0x00], 0),
            (0x07, &[0xff], 2_047),
            (0x08, &[0x00, 0x00], 2_048),
            (0x0f, &[0xff, 0xff], 526_335),
            (0x10, &[0x00, 0x00, 0x00], 526_336),
            (0x10, &[0x01, 0x02, 0x03], 592_387),
            (0x17, &[0xff, 0xff, 0xff], 134_744_063),
            (0x18, &[0x00, 0x00, 0x00, 0x00], 0),
            (0x1f, &[0xff, 0xff, 0xff, 0xff], 4_294_967_295),
        ];
        for &(size, payload, target) in cases {
            let mut buf = vec![0];
            buf.extend_from_slice(payload);
            let continuation = buf.len();
            buf.extend([0xa1, 42]);
            let mut decoder = Decoder::new(&buf, 1);
            assert_eq!(decoder.decode_pointer(size), target);
            assert_eq!(decoder.offset(), continuation);
            assert_eq!(u16::deserialize(&mut decoder).unwrap(), 42);

            for limit in 1..continuation {
                let mut decoder = Decoder::new_with_limit(&buf, 1, limit);
                assert_eq!(decoder.decode_pointer(size), limit);
                assert_eq!(decoder.offset(), limit);
                assert!(u16::deserialize(&mut decoder).is_err());
            }
        }
    }

    fn compare_key_decoders(buf: &[u8], start: usize, limit: usize, remaining: u32) {
        for budgeted in [false, true] {
            let mut fast = Decoder::new_with_limit(buf, start, limit);
            let mut general = Decoder::new_with_limit(buf, start, limit);
            if budgeted {
                fast.activate_budget();
                general.activate_budget();
            }
            fast.payload_remaining = remaining;
            general.payload_remaining = remaining;
            let actual = fast.read_str_as_bytes().map_err(|e| format!("{e:?}"));
            let expected = general.read_reference_key().map_err(|e| format!("{e:?}"));
            assert_eq!(
                actual, expected,
                "start={start}, limit={limit}, remaining={remaining}, budgeted={budgeted}"
            );
            assert_eq!(fast.current_ptr, general.current_ptr);
            assert_eq!(fast.state, general.state);
            assert_eq!(fast.payload_remaining, general.payload_remaining);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "too slow under Miri")]
    fn key_decoding_preserves_values_errors_cursors_and_budgets() {
        let mut buf = [0x61; 80];
        buf[..2].copy_from_slice(&[0x20, 10]);
        for control in 0..=255 {
            buf[10] = control;
            for limit in 0..=buf.len() {
                for remaining in [0, 1, 2, 28, 29, 4096] {
                    compare_key_decoders(&buf, 0, limit, remaining);
                    compare_key_decoders(&buf, 10, limit, remaining);
                }
            }
        }

        for pointer in 0..2048 {
            let mut buf = [0x61; 2112];
            buf[2080..2082].copy_from_slice(&[0x20 | ((pointer >> 8) as u8), pointer as u8]);
            // Raw keys need not be valid UTF-8. Keep the pointer token after
            // every possible target so it cannot overlap the string payload.
            buf[pointer..pointer + 3].copy_from_slice(&[0x42, 0xFF, 0xFE]);
            compare_key_decoders(&buf, 2080, buf.len(), 1);
            compare_key_decoders(&buf, 2080, buf.len(), 2);
        }
    }

    // Kept out of the exhaustive test above so Miri still checks the
    // unchecked reads at the buffer edges, on fewer random buffers.
    #[test]
    fn key_decoding_preserves_edge_cursors_on_random_buffers() {
        let rounds = if cfg!(miri) { 4 } else { 8192 };
        let mut buf = [0; 80];
        let mut state = 0x4D59_5DF4_D0F3_3173_u64;
        for _ in 0..rounds {
            for byte in &mut buf {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                *byte = (state >> 32) as u8;
            }
            for start in [0, 1, 10, 79, 80, usize::MAX] {
                compare_key_decoders(&buf, start, buf.len(), 0);
                compare_key_decoders(&buf, start, buf.len(), 4096);
            }
        }
    }

    // Each control byte as the last or second-to-last byte, where a read past
    // the limit would leave the buffer. Small enough to run under Miri.
    #[test]
    fn key_decoding_handles_every_control_byte_at_the_buffer_end() {
        let mut buf = [0x61; 80];
        for control in 0..=255 {
            for start in [78, 79] {
                buf[start] = control;
                compare_key_decoders(&buf, start, buf.len(), 4096);
                buf[start] = 0x61;
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "too slow under Miri")]
    fn key_decoders_agree_on_pointer_widths_and_extended_strings() {
        let pointers: &[(&[u8], usize)] = &[
            (&[0x20, 8], 8),
            (&[0x28, 0, 0], 2048),
            (&[0x30, 0, 0, 0], 526_336),
            (&[0x38, 0, 0, 0, 8], 8),
        ];
        for &(pointer, target) in pointers {
            for size in [0, 1, 28, 29, 285] {
                let mut buf = pointer.to_vec();
                buf.resize(target, 0);
                match size {
                    0..=28 => buf.push(0x40 | size as u8),
                    29 => buf.extend_from_slice(&[0x5D, 0]),
                    285 => buf.extend_from_slice(&[0x5E, 0, 0]),
                    _ => unreachable!(),
                }
                buf.resize(buf.len() + size, b'k');
                for limit in [pointer.len() - 1, target, buf.len() - 1, buf.len()] {
                    for remaining in [0, 28, 4096] {
                        compare_key_decoders(&buf, 0, limit, remaining);
                    }
                }
            }
        }
    }

    #[test]
    fn widening_uses_the_requested_visitor_method() {
        // A pointer to u32::MAX followed by an inline uint16.
        let buf = [0x20, 4, 0xa1, 42, 0xc4, 0xff, 0xff, 0xff, 0xff];
        let mut decoder = Decoder::new(&buf, 0);
        assert_eq!(
            decoder.deserialize_u64(RawValueVisitor).unwrap(),
            RawValue::U64(u64::from(u32::MAX))
        );
        assert_eq!(u16::deserialize(&mut decoder).unwrap(), 42);

        // Types without a matching MMDB type still receive the stored type.
        let mut decoder = Decoder::new(&[0x01, 0x03, 7], 0);
        assert_eq!(
            decoder.deserialize_i64(RawValueVisitor).unwrap(),
            RawValue::U128(7)
        );
    }

    #[test]
    fn widening_rejects_incompatible_types_before_calling_the_visitor() {
        // RawValueVisitor would accept all of these values.
        let mut uint32 = Decoder::new(&[0xc1, 1], 0);
        let mut int32 = Decoder::new(&[0x01, 0x01, 1], 0);
        let mut uint16 = Decoder::new(&[0xa1, 1], 0);
        let mut double = Decoder::new(&[0x68, 0, 0, 0, 0, 0, 0, 0, 0], 0);
        for result in [
            uint32.deserialize_u16(RawValueVisitor),
            int32.deserialize_u64(RawValueVisitor),
            uint16.deserialize_f64(RawValueVisitor),
            double.deserialize_f32(RawValueVisitor),
        ] {
            assert!(matches!(
                *result.unwrap_err(),
                MaxMindDbError::Decoding { .. }
            ));
        }
    }

    #[test]
    fn widening_checks_pointer_targets_and_restores_the_cursor() {
        for target in [
            &[0xa2, 1][..],      // Truncated uint16.
            &[0xa3, 0, 0, 1],    // Oversized uint16.
            &[0x20, 6, 0xa1, 1], // Pointer to a pointer to uint16.
        ] {
            let mut buf = vec![0x20, 4, 0xa1, 42];
            buf.extend_from_slice(target);
            let mut decoder = Decoder::new(&buf, 0);
            let err = u32::deserialize(&mut decoder).unwrap_err();
            assert!(matches!(*err, MaxMindDbError::InvalidDatabase { .. }));
            assert_eq!(decoder.state & super::DEPTH_MASK, 0);
            assert_eq!(u16::deserialize(&mut decoder).unwrap(), 42);
        }
    }

    #[test]
    fn typed_pointer_errors_restore_continuation_and_depth() {
        let targets: &[&[u8]] = &[
            &[],           // Missing target header.
            &[0x5d],       // Truncated extended string length.
            &[0xc0],       // Wrong type: uint32 instead of string.
            &[0x20, 0],    // Pointer to another pointer.
            &[0x41],       // Truncated string payload.
            &[0x41, b'x'], // Valid string.
        ];
        for &target in targets {
            let mut buf = vec![0x20, 4, 0xa1, 42];
            buf.extend_from_slice(target);
            let mut decoder = Decoder::new(&buf, 0);
            let result = <&str>::deserialize(&mut decoder);
            if target == [0x41, b'x'] {
                assert_eq!(result.unwrap(), "x");
            } else {
                assert!(result.is_err());
            }
            assert_eq!(decoder.offset(), 2);
            assert_eq!(decoder.state & super::DEPTH_MASK, 0);
            assert_eq!(u16::deserialize(&mut decoder).unwrap(), 42);
        }
    }

    #[test]
    fn typed_pointer_depth_limit_restores_continuation() {
        let buf = [0x20, 4, 0xa1, 42, 0x41, b'x'];
        let mut decoder = Decoder::new(&buf, 0);
        for _ in 0..super::MAXIMUM_DATA_STRUCTURE_DEPTH {
            decoder.enter_nested().unwrap();
        }

        let error = <&str>::deserialize(&mut decoder).unwrap_err();
        assert!(matches!(
            *error,
            MaxMindDbError::InvalidDatabase {
                offset: Some(4),
                ..
            }
        ));
        assert!(error
            .to_string()
            .contains("exceeded maximum data structure depth"));
        assert_eq!(decoder.offset(), 2);
        assert_eq!(
            decoder.state & super::DEPTH_MASK,
            u32::from(super::MAXIMUM_DATA_STRUCTURE_DEPTH)
        );
        assert_eq!(u16::deserialize(&mut decoder).unwrap(), 42);
    }

    #[cfg(not(feature = "unsafe-str-decode"))]
    #[test]
    #[cfg_attr(miri, ignore = "too slow under Miri")]
    fn ascii_check_covers_every_byte_at_word_boundaries() {
        for len in 0..=80 {
            let mut storage = vec![0x7f; len + 7];
            for offset in 0..8 {
                let bytes = &mut storage[offset..offset + len];
                assert!(super::is_ascii(bytes));
                for index in 0..len {
                    for byte in 0x80..=0xff {
                        bytes[index] = byte;
                        assert!(
                            !super::is_ascii(bytes),
                            "accepted non-ASCII byte {byte} at index {index}, length {len}, offset {offset}"
                        );
                    }
                    bytes[index] = 0x7f;
                }
            }
        }
    }

    #[test]
    fn ignored_any_skips_pointer_targets_but_verification_follows_them() {
        for (pointer_size, control) in [(1, 0x20), (2, 0x28), (3, 0x30), (4, 0x38)] {
            // Each pointer targets a location outside this buffer. Skipping
            // must resume at the next value without expanding that target.
            let mut encoded = vec![control];
            encoded.resize(pointer_size + 1, 0xff);
            let continuation = encoded.len();
            encoded.extend([0xa1, 42]); // uint16 with a one-byte payload
            let mut decoder = Decoder::new(&encoded, 0);
            serde::de::IgnoredAny::deserialize(&mut decoder).unwrap();
            assert_eq!(decoder.offset(), continuation);
            assert_eq!(u16::deserialize(&mut decoder).unwrap(), 42);
            assert_eq!(decoder.offset(), encoded.len());

            let mut decoder = Decoder::new(&encoded, 0);
            let err = decoder
                .skip_value_for_verification(&mut VerificationState::new(decoder.buf.len()))
                .unwrap_err();
            assert!(matches!(*err, MaxMindDbError::InvalidDatabase { .. }));

            // Every truncated payload must fail without advancing beyond the
            // header, even when bytes exist outside the decoder's limit.
            for limit in 1..continuation {
                for buf in [&encoded[..limit], &encoded[..]] {
                    let mut decoder = Decoder::new_with_limit(buf, 0, limit);
                    let err = serde::de::IgnoredAny::deserialize(&mut decoder).unwrap_err();
                    assert!(matches!(
                        *err,
                        MaxMindDbError::InvalidDatabase { message, offset: Some(1) }
                            if message == format!("pointer of size {pointer_size}")
                    ));
                    assert_eq!(decoder.offset(), 1);
                }
            }
        }
    }

    #[test]
    fn failed_enum_peek_restores_the_cursor() {
        let mut decoder = Decoder::new(&[0x20, 99], 0);
        let mut seq = super::ArrayAccess {
            de: &mut decoder,
            count: 2,
        };
        assert!(seq.next_element::<DataEnum>().is_err());
        assert_eq!(seq.size_hint(), Some(1));
        assert_eq!(decoder.offset(), 0);
    }

    #[test]
    fn failed_identifier_pointer_resumes_after_the_pointer() {
        let mut decoder = Decoder::new(&[0x20, 99, 0xa1, 42], 0);
        assert!(RawIdentifierSeed.deserialize(&mut decoder).is_err());
        assert_eq!(u16::deserialize(&mut decoder).unwrap(), 42);
    }

    #[test]
    fn failed_pointer_at_depth_limit_restores_the_cursor() {
        let mut decoder = Decoder::new(&[0x20, 99, 0xa1, 42], 0);
        decoder.state = u32::from(super::MAXIMUM_DATA_STRUCTURE_DEPTH);
        assert!(serde_json::Value::deserialize(&mut decoder).is_err());
        assert_eq!(decoder.offset(), 2);
    }

    #[test]
    fn test_decoder_caps_impossible_container_size_hint() {
        // Extended array with 284 declared elements and no element payload.
        let mut decoder = Decoder::new(&[0x1d, 0x04, 0xff], 0);
        let err = Vec::<serde::de::IgnoredAny>::deserialize(&mut decoder).unwrap_err();

        assert!(matches!(*err, MaxMindDbError::InvalidDatabase { .. }));
        assert!(err.to_string().contains("unexpected end of buffer"));
    }

    #[test]
    fn ignored_any_rejects_excessive_inline_container_work() {
        // Extended array with 65,536 declared elements and no payload. An
        // ignored inline container still requires one loop iteration per
        // child, so it shares the logical-value operation budget.
        let mut decoder = Decoder::new(&[0x1e, 0x04, 0xfe, 0xe3], 0);
        let err = serde::de::IgnoredAny::deserialize(&mut decoder).unwrap_err();

        assert!(err
            .to_string()
            .contains("maximum number of data structure values"));
    }

    #[test]
    fn ignored_any_rejects_excessive_inline_map_work() {
        // A 32,768-entry map contains 65,536 children in addition to the map
        // itself, so it cannot fit within the logical-value operation budget.
        let mut decoder = Decoder::new(&[0xfe, 0x7e, 0xe3], 0);
        let err = serde::de::IgnoredAny::deserialize(&mut decoder).unwrap_err();

        assert!(matches!(*err, MaxMindDbError::ResourceLimit { .. }));
        assert!(err
            .to_string()
            .contains("maximum number of data structure values"));
    }

    #[test]
    fn navigation_rejects_excessive_declared_container_work() {
        let mut decoder = Decoder::new(&[0x1e, 0x04, 0xfe, 0xe3], 0);
        let err = decoder.consume_container_header().unwrap_err();

        assert!(err
            .to_string()
            .contains("maximum number of data structure values"));
    }

    #[test]
    fn oversized_containers_fail_before_visitor_entry() {
        use std::cell::Cell;

        struct EntryVisitor<'a>(&'a Cell<bool>);
        impl<'de> Visitor<'de> for EntryVisitor<'_> {
            type Value = ();

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a container")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, _: A) -> Result<(), A::Error> {
                self.0.set(true);
                Ok(())
            }

            fn visit_map<A: MapAccess<'de>>(self, _: A) -> Result<(), A::Error> {
                self.0.set(true);
                Ok(())
            }
        }

        let mut array = vec![0x1e, 0x04, 0xfe, 0xe3]; // 65,536 elements
        array.extend([0x00, 0x07].repeat(65_536)); // false
        let mut map = vec![0xfe, 0x7e, 0xe3]; // 32,768 entries
        map.extend([0x40, 0x00, 0x07].repeat(32_768)); // empty string => false

        // Complete payloads leave room for a large size hint. Neither concrete
        // nor dynamic entry points may expose it to a visitor before rejecting.
        for (is_map, bytes) in [(false, array), (true, map)] {
            for dynamic in [false, true] {
                let entered = Cell::new(false);
                let mut decoder = Decoder::new(&bytes, 0);
                let visitor = EntryVisitor(&entered);
                let result = if dynamic {
                    decoder.deserialize_any(visitor)
                } else if is_map {
                    decoder.deserialize_map(visitor)
                } else {
                    decoder.deserialize_seq(visitor)
                };
                assert!(matches!(
                    result.map_err(|error| *error),
                    Err(MaxMindDbError::ResourceLimit { .. })
                ));
                assert!(
                    !entered.get(),
                    "visitor entered: map={is_map}, dynamic={dynamic}"
                );
            }
        }
    }

    #[test]
    fn city_subdivisions_reject_declared_size_before_allocating() {
        // Extended array with 65,536 elements and no payload. Concrete Vec
        // decoding must reject its declared children before Serde sees the
        // size hint and can allocate for them.
        let mut decoder = Decoder::new(&[0x1e, 0x04, 0xfe, 0xe3], 0);
        let err =
            Vec::<crate::geoip2::city::Subdivision<'_>>::deserialize(&mut decoder).unwrap_err();

        assert!(matches!(*err, MaxMindDbError::ResourceLimit { .. }));
        assert!(err
            .to_string()
            .contains("maximum number of data structure values"));
    }

    #[test]
    fn concrete_map_rejects_declared_size_before_allocating() {
        // Extended map with 32,768 entries and no payload. Map children include
        // both keys and values, so this exceeds the 65,536-value operation
        // budget once the top-level map itself is included. The rejection must
        // happen before HashMap receives a size hint and can allocate.
        let mut decoder = Decoder::new(&[0xfe, 0x7e, 0xe3], 0);
        let err =
            std::collections::HashMap::<String, serde::de::IgnoredAny>::deserialize(&mut decoder)
                .unwrap_err();

        assert!(matches!(*err, MaxMindDbError::ResourceLimit { .. }));
        assert!(err
            .to_string()
            .contains("maximum number of data structure values"));
    }

    #[test]
    #[cfg_attr(miri, ignore = "too slow under Miri")]
    fn concrete_sequence_charges_repeated_shared_struct_maps() {
        #[derive(Debug, Deserialize)]
        struct EmptyRecord {}

        // A shared 200-entry map followed by an array of 300 pointers to that
        // map. Every map entry is unknown to EmptyRecord. Ignoring its value is
        // cheap, but the requested struct still has to examine every key each
        // time the pointer target is decoded. Aggregate container reservation
        // rejects that fan-out after bounded work.
        let mut buf = vec![0xfd, 171]; // map size: 29 + 171 = 200
        for _ in 0..200 {
            buf.extend_from_slice(&[0x40, 0xe0]); // empty string => empty map
        }
        let array_offset = buf.len();
        buf.extend_from_slice(&[0x1e, 0x04, 0x00, 0x0f]); // array size: 300
        for _ in 0..300 {
            append_pointer(&mut buf, 0);
        }

        let mut decoder = Decoder::new(&buf, array_offset);
        let err = Vec::<EmptyRecord>::deserialize(&mut decoder).unwrap_err();

        assert!(matches!(*err, MaxMindDbError::ResourceLimit { .. }));
        assert!(err
            .to_string()
            .contains("maximum number of data structure values"));
    }

    #[test]
    #[cfg_attr(miri, ignore = "too slow under Miri")]
    fn concrete_sequence_charges_repeated_string_payloads() {
        // One 4 KiB string followed by an array of 600 pointers to it. The
        // array activates the operation budget, and direct &str decoding must
        // recharge the shared payload for every logical occurrence.
        let (buf, array_offset) = repeated_4k_payload_array(0x5e, 600);

        let mut decoder = Decoder::new(&buf, array_offset);
        let err = Vec::<&str>::deserialize(&mut decoder).unwrap_err();

        assert!(matches!(*err, MaxMindDbError::ResourceLimit { .. }));
        assert!(err
            .to_string()
            .contains("maximum size of data structure string and bytes"));
    }

    #[test]
    fn direct_byte_buf_decoding_charges_repeated_payloads() {
        let (buf, array_offset) = repeated_4k_payload_array(0x9e, 600);
        let mut decoder = Decoder::new(&buf, array_offset);
        let err = Vec::<OwnedBytes>::deserialize(&mut decoder).unwrap_err();

        assert!(matches!(*err, MaxMindDbError::ResourceLimit { .. }));
        assert!(err
            .to_string()
            .contains("maximum size of data structure string and bytes"));
    }

    #[test]
    fn raw_string_decoding_charges_repeated_payloads() {
        let (buf, array_offset) = repeated_4k_payload_array(0x5e, 600);
        let mut decoder = Decoder::new(&buf, array_offset);
        let err = RawValueSeed.deserialize(&mut decoder).unwrap_err();

        assert!(matches!(*err, MaxMindDbError::ResourceLimit { .. }));
        assert!(err
            .to_string()
            .contains("maximum size of data structure string and bytes"));
    }

    #[derive(Debug, Deserialize)]
    enum StandaloneScalarEnum {
        Known,
    }

    fn large_string(size: usize) -> Vec<u8> {
        assert!((65_821..=65_821 + 0xff_ff_ff).contains(&size));
        let encoded_size = (size - 65_821) as u32;
        let mut buf = vec![0x5f]; // string with a three-byte extended size
        buf.extend_from_slice(&encoded_size.to_be_bytes()[1..]);
        buf.resize(buf.len() + size, b'a');
        buf
    }

    #[test]
    #[cfg_attr(miri, ignore = "too slow under Miri")]
    fn partial_struct_skips_unknown_inline_payload_over_budget() {
        #[derive(Deserialize)]
        struct PartialRecord {
            known: bool,
        }

        let payload_size = super::MAXIMUM_DATA_STRUCTURE_BYTES + 1;
        for control in [0x5f, 0x9f] {
            let mut payload = large_string(payload_size);
            payload[0] = control; // string or bytes with a three-byte extended size

            let mut buf = vec![0xe2, 0x47]; // two-entry map, seven-byte key
            buf.extend_from_slice(b"unknown");
            buf.extend_from_slice(&payload);
            buf.extend_from_slice(&[0x45]); // five-byte key
            buf.extend_from_slice(b"known");
            buf.extend_from_slice(&[0x01, 0x07]); // true

            let mut decoder = Decoder::new(&buf, 0);
            let decoded = PartialRecord::deserialize(&mut decoder).unwrap();
            assert!(decoded.known);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "too slow under Miri")]
    fn budgeted_standalone_scalar_entry_points_enforce_payload_limit() {
        // The enum identifier receives the 32-byte allowance, so exceed both
        // that allowance and the ordinary 2 MiB payload budget by one byte.
        let size =
            super::MAXIMUM_DATA_STRUCTURE_BYTES + super::MAXIMUM_UNCHARGED_IDENTIFIER_BYTES + 1;
        let buf = large_string(size);

        let mut decoder = Decoder::new(&buf, 0);
        let err = serde_json::Value::deserialize(&mut decoder).unwrap_err();
        assert!(matches!(*err, MaxMindDbError::ResourceLimit { .. }));

        let mut decoder = Decoder::new(&buf, 0);
        let err = RawValueSeed.deserialize(&mut decoder).unwrap_err();
        assert!(matches!(*err, MaxMindDbError::ResourceLimit { .. }));

        let mut decoder = Decoder::new(&buf, 0);
        let err = StandaloneScalarEnum::deserialize(&mut decoder).unwrap_err();
        assert!(matches!(*err, MaxMindDbError::ResourceLimit { .. }));

        // A directly requested typed scalar intentionally retains its
        // unbudgeted fast path because one scalar cannot amplify through
        // container or pointer fan-out.
        let mut decoder = Decoder::new(&buf, 0);
        let decoded = <&str>::deserialize(&mut decoder).unwrap();
        assert_eq!(decoded.len(), size);
    }

    #[test]
    #[cfg_attr(miri, ignore = "too slow under Miri")]
    fn standalone_scalar_retains_unbudgeted_fast_path() {
        let size = super::MAXIMUM_DATA_STRUCTURE_BYTES + 1;
        let buf = large_string(size);

        let mut decoder = Decoder::new(&buf, 0);
        let decoded = <&str>::deserialize(&mut decoder).unwrap();
        assert_eq!(decoded.len(), size);
    }

    fn repeated_4k_payload_array(control: u8, element_count: usize) -> (Vec<u8>, usize) {
        // A shared 4 KiB string or bytes value followed by an array of pointers
        // to it. Both payload types use the same extended-size representation.
        assert!(matches!(control, 0x5e | 0x9e));
        let mut buf = vec![control, 0x0e, 0xe3]; // size: 285 + 3,811 = 4,096
        buf.resize(buf.len() + 4096, b'a');
        let array_offset = buf.len();

        assert!((285..=u16::MAX as usize + 285).contains(&element_count));
        buf.extend_from_slice(&[0x1e, 0x04]); // array with a two-byte extended size
        buf.extend_from_slice(&((element_count - 285) as u16).to_be_bytes());
        for _ in 0..element_count {
            append_pointer(&mut buf, 0);
        }

        (buf, array_offset)
    }

    fn pointer_key_map(entry_count: usize) -> (Vec<u8>, usize) {
        // A shared 4 KiB string followed by a map whose keys all point to it.
        let mut buf = vec![0x5e, 0x0e, 0xe3]; // string size: 285 + 3,811 = 4,096
        buf.resize(buf.len() + 4096, b'k');
        let map_offset = buf.len();

        assert!((285..=u16::MAX as usize + 285).contains(&entry_count));
        buf.push(0xfe); // map with a two-byte extended size
        buf.extend_from_slice(&((entry_count - 285) as u16).to_be_bytes());
        for _ in 0..entry_count {
            append_pointer(&mut buf, 0);
            buf.extend_from_slice(&[0x00, 0x07]); // false
        }

        (buf, map_offset)
    }

    fn repeated_inline_key_map_array(element_count: usize) -> (Vec<u8>, usize) {
        // A one-entry map with a 4 KiB inline key, followed by an array of
        // pointers that repeatedly expands that map.
        let mut buf = vec![0xe1, 0x5e, 0x0e, 0xe3]; // map(1), string(4,096)
        buf.resize(buf.len() + 4096, b'k');
        buf.extend_from_slice(&[0x00, 0x07]); // false
        let array_offset = buf.len();

        assert!((285..=u16::MAX as usize + 285).contains(&element_count));
        buf.extend_from_slice(&[0x1e, 0x04]); // array with a two-byte extended size
        buf.extend_from_slice(&((element_count - 285) as u16).to_be_bytes());
        for _ in 0..element_count {
            append_pointer(&mut buf, 0);
        }

        (buf, array_offset)
    }

    #[test]
    fn dynamic_map_keys_are_charged_once() {
        // 512 copies of a 4 KiB key exactly fill the 2 MiB payload budget.
        // Dynamic maps precharge keys before invoking an identifier visitor;
        // the visitor must not charge the same payload a second time.
        let (buf, map_offset) = pointer_key_map(512);
        let mut decoder = Decoder::new(&buf, map_offset);
        let value = RawValueSeed.deserialize(&mut decoder).unwrap();

        let RawValue::Map(entries) = value else {
            panic!("expected map");
        };
        assert_eq!(entries.len(), 512);

        // Raw identifiers have a small uncharged allowance. The full dynamic
        // precharge must still reject the first key beyond the payload budget.
        let (buf, map_offset) = pointer_key_map(513);
        let mut decoder = Decoder::new(&buf, map_offset);
        let err = RawValueSeed.deserialize(&mut decoder).unwrap_err();
        assert!(matches!(*err, MaxMindDbError::ResourceLimit { .. }));
        assert!(err
            .to_string()
            .contains("maximum size of data structure string and bytes"));
    }

    fn compare_dynamic_key<'de, K>(
        buf: &'de [u8],
        start: usize,
        limit: usize,
        remaining: u32,
        seed: K,
    ) where
        K: DeserializeSeed<'de> + Copy,
        K::Value: fmt::Debug + PartialEq,
    {
        let mut decoder = Decoder::new_with_limit(buf, start, limit);
        let mut original = Decoder::new_with_limit(buf, start, limit);
        for de in [&mut decoder, &mut original] {
            de.activate_budget();
            de.payload_remaining = remaining;
        }

        let actual = super::MapAccessor::<true> {
            de: &mut decoder,
            count: 2,
        }
        .next_key_seed(seed)
        .map_err(|error| format!("{error:?}"));
        // Parse the header independently and run the seed on the ordinary
        // decoder. Dynamic keys always cost at least their full byte length.
        let expected = (|| {
            original.read_reference_key()?;
            let after = original.payload_remaining;
            original.current_ptr = start;
            original.payload_remaining = remaining;
            let result = seed.deserialize(&mut original).map(Some);
            original.payload_remaining = original.payload_remaining.min(after);
            result
        })()
        .map_err(|error: super::DecoderError| format!("{error:?}"));

        assert_eq!(
            actual, expected,
            "start={start}, limit={limit}, remaining={remaining}"
        );
        assert_eq!(decoder.current_ptr, original.current_ptr);
        assert_eq!(decoder.state, original.state);
        assert_eq!(decoder.payload_remaining, original.payload_remaining);
    }

    #[test]
    fn failed_key_pointer_resumes_at_the_map_value() {
        let mut decoder = Decoder::new(&[0x20, 99, 0xa1, 42], 0);
        let mut map = super::MapAccessor::<true> {
            de: &mut decoder,
            count: 2,
        };
        let err = map.next_key::<String>().unwrap_err();
        assert!(matches!(
            *err,
            MaxMindDbError::InvalidDatabase {
                offset: Some(99),
                ..
            }
        ));
        assert_eq!(map.size_hint(), Some(0));
        assert_eq!(map.next_value::<u16>().unwrap(), 42);
    }

    #[test]
    #[cfg_attr(miri, ignore = "too slow under Miri")]
    fn dynamic_map_keys_preserve_values_errors_cursors_and_budgets() {
        let mut buf = [0x61; 80];
        buf[..2].copy_from_slice(&[0x20, 10]);
        for control in 0..=255 {
            buf[10] = control;
            for limit in 0..=buf.len() {
                for remaining in [0, 1, 28, 32, 4096] {
                    compare_dynamic_key(&buf, 0, limit, remaining, RawIdentifierSeed);
                    compare_dynamic_key(&buf, 10, limit, remaining, RawIdentifierSeed);
                }
            }
        }
        for &(pointer, target) in &[
            (&[0x20, 8][..], 8),
            (&[0x28, 0, 0][..], 2048),
            (&[0x30, 0, 0, 0][..], 526_336),
            (&[0x38, 0, 0, 0, 8][..], 8),
        ] {
            let mut buf = pointer.to_vec();
            buf.resize(target, 0);
            buf.extend([0x5e, 0, 0]); // 285-byte string
            buf.resize(buf.len() + 285, 0xff); // identifiers preserve raw UTF-8 bytes
            for limit in [pointer.len() - 1, target, buf.len() - 1, buf.len()] {
                for remaining in [0, 284, 285, 4096] {
                    compare_dynamic_key(&buf, 0, limit, remaining, RawIdentifierSeed);
                }
            }
        }
    }

    #[test]
    fn invalid_key_errors_identify_the_type_and_offset() {
        for (key, message, offset) in [
            (&[0x81, 0xff][..], "expected string map key, got type 4", 1),
            (&[0xa1, 42], "expected string map key, got type 5", 1),
            (&[0xe0], "expected string map key, got type 7", 1),
            (
                &[0x20, 2, 0xa1, 42],
                "expected string map key, got type 5",
                2,
            ),
            (&[0xdd], "expected string map key, got type 6", 1),
        ] {
            let mut check = Decoder::new(key, 0);
            let verification = check
                .verify_map_key(0, &mut VerificationState::new(key.len()))
                .unwrap_err();
            for kind in [super::KeyKind::Typed, super::KeyKind::Dynamic] {
                let mut decoder = Decoder::new(key, 0);
                decoder.activate_budget();
                let err = decoder
                    .deserialize_key(kind, RawIdentifierSeed)
                    .unwrap_err();
                assert_eq!(err.to_string(), verification.to_string());
                let MaxMindDbError::InvalidDatabase {
                    message: actual,
                    offset: pos,
                } = *err
                else {
                    panic!("expected an invalid database error, got {err}");
                };
                assert_eq!(actual, message);
                assert_eq!(pos, Some(offset));
                assert_eq!(decoder.offset(), offset);
            }
        }
    }

    #[test]
    fn string_keys_match_direct_decoding_at_the_limits() {
        use std::marker::PhantomData;

        // Compare with ordinary string decoding, including the cursor and
        // the byte charge after a pointer, a depth error, or a short budget.
        fn compare<'de, T: Deserialize<'de> + fmt::Debug + PartialEq>(buf: &'de [u8]) {
            // Exercise one limit at a time. Key validation charges long
            // identifiers before the seed can check the pointer depth.
            for (depth, remaining) in [
                (1, 0),
                (1, 1),
                (1, 32),
                (1, 33),
                (super::MAXIMUM_DATA_STRUCTURE_DEPTH, 4096),
            ] {
                let mut key = Decoder::new(buf, 0);
                let mut direct = Decoder::new(buf, 0);
                for de in [&mut key, &mut direct] {
                    de.activate_budget();
                    de.state |= u32::from(depth);
                    de.payload_remaining = remaining;
                }
                let actual = key.deserialize_key(super::KeyKind::Typed, PhantomData::<T>);
                let expected = T::deserialize(&mut direct);
                assert_eq!(
                    actual.map_err(|e| e.to_string()),
                    expected.map_err(|e| e.to_string())
                );
                assert_eq!(key.offset(), direct.offset());
                assert_eq!(key.state, direct.state);
                assert_eq!(key.payload_remaining, direct.payload_remaining);
            }
        }

        let long_key = [&[0x5d, 4][..], &[b'x'; 33]].concat();
        for key in [b"\x41x".to_vec(), long_key] {
            for buf in [key.clone(), [vec![0x20, 2], key].concat()] {
                compare::<String>(&buf);
                compare::<&str>(&buf);
            }
        }
    }

    #[test]
    fn dynamic_map_keys_preserve_other_serde_entry_points() {
        use std::marker::PhantomData;

        let cases: &[&[u8]] = &[
            &[0x41, b'x'],
            &[0x20, 4, 0xa1, 42, 0x41, b'x'],
            &[0x20, 4, 0xa1, 42, 0x41],
        ];
        for &buf in cases {
            for remaining in [0, 1, 4096] {
                compare_dynamic_key(buf, 0, buf.len(), remaining, PhantomData::<String>);
                compare_dynamic_key(
                    buf,
                    0,
                    buf.len(),
                    remaining,
                    PhantomData::<serde_json::Value>,
                );
                compare_dynamic_key(
                    buf,
                    0,
                    buf.len(),
                    remaining,
                    PhantomData::<serde::de::IgnoredAny>,
                );
            }
        }
    }

    #[test]
    #[cfg(not(feature = "unsafe-str-decode"))]
    fn dynamic_map_keys_do_not_bypass_utf8_validation_for_strings() {
        use std::marker::PhantomData;

        for buf in [&[0x41, 0xff][..], &[0x20, 2, 0x41, 0xff][..]] {
            compare_dynamic_key(buf, 0, buf.len(), 4096, PhantomData::<String>);
            compare_dynamic_key(buf, 0, buf.len(), 4096, PhantomData::<serde_json::Value>);
            compare_dynamic_key(buf, 0, buf.len(), 4096, RawIdentifierSeed);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "too slow under Miri")]
    fn dynamic_any_map_keys_are_charged_once() {
        // deserialize_any activates the budget itself. The map accessor's
        // precharge must still suppress exactly one payload charge rather than
        // charging each 4 KiB key twice.
        let (buf, map_offset) = pointer_key_map(512);
        let mut decoder = Decoder::new(&buf, map_offset);
        assert_eq!(
            decoder.deserialize_any(AnyKeyMapVisitor).unwrap(),
            AnyKeyMap(512)
        );

        // The precharge remains effective: one additional key exceeds 2 MiB.
        let (buf, map_offset) = pointer_key_map(513);
        let mut decoder = Decoder::new(&buf, map_offset);
        let err = decoder.deserialize_any(AnyKeyMapVisitor).unwrap_err();
        assert!(matches!(*err, MaxMindDbError::ResourceLimit { .. }));
        assert!(err
            .to_string()
            .contains("maximum size of data structure string and bytes"));
    }

    #[test]
    fn navigation_charges_repeated_pointer_keys() {
        let (buf, map_offset) = pointer_key_map(513);
        let mut decoder = Decoder::new(&buf, map_offset);
        let (size, type_num) = decoder.consume_container_header().unwrap();
        assert_eq!((size, type_num), (513, super::TYPE_MAP));

        for _ in 0..512 {
            assert_eq!(decoder.read_str_as_bytes().unwrap().len(), 4096);
            decoder.skip_value().unwrap();
        }
        let err = decoder.read_str_as_bytes().unwrap_err();

        assert!(err
            .to_string()
            .contains("maximum size of data structure string and bytes"));
    }

    #[test]
    #[cfg_attr(miri, ignore = "too slow under Miri")]
    fn flattened_pointer_keys_cannot_bypass_payload_budget() {
        #[derive(Debug, Deserialize)]
        struct Flattened {
            #[serde(flatten)]
            fields: std::collections::HashMap<String, serde::de::IgnoredAny>,
        }

        // Each key charges 4,096 - 32 = 4,064 bytes after the per-identifier
        // allowance. 516 copies leave 128 bytes in the 2 MiB payload budget.
        let (buf, map_offset) = pointer_key_map(516);
        let mut decoder = Decoder::new(&buf, map_offset);
        let decoded = Flattened::deserialize(&mut decoder).unwrap();
        assert_eq!(decoded.fields.len(), 1);

        // The 517th copy exceeds that budget. Serde buffers flattened keys, so
        // concrete struct identifier decoding must charge long keys while
        // ordinary short City keys stay on the uncharged fast path.
        let (buf, map_offset) = pointer_key_map(517);
        let mut decoder = Decoder::new(&buf, map_offset);
        let err = Flattened::deserialize(&mut decoder).unwrap_err();

        assert!(matches!(*err, MaxMindDbError::ResourceLimit { .. }));
        assert!(err
            .to_string()
            .contains("maximum size of data structure string and bytes"));
    }

    #[test]
    #[cfg_attr(miri, ignore = "too slow under Miri")]
    fn repeated_maps_with_inline_keys_cannot_bypass_payload_budget() {
        #[derive(Debug, Deserialize)]
        struct Flattened {
            #[serde(flatten)]
            fields: std::collections::HashMap<String, serde::de::IgnoredAny>,
        }

        // The inline path has the same exact boundary as pointer-backed keys.
        let (buf, array_offset) = repeated_inline_key_map_array(516);
        let mut decoder = Decoder::new(&buf, array_offset);
        let decoded = Vec::<Flattened>::deserialize(&mut decoder).unwrap();
        assert_eq!(decoded.len(), 516);
        assert!(decoded.iter().all(|value| value.fields.len() == 1));

        // One additional expansion exceeds the aggregate identifier budget.
        let (buf, array_offset) = repeated_inline_key_map_array(517);
        let mut decoder = Decoder::new(&buf, array_offset);
        let err = Vec::<Flattened>::deserialize(&mut decoder).unwrap_err();

        assert!(matches!(*err, MaxMindDbError::ResourceLimit { .. }));
        assert!(err
            .to_string()
            .contains("maximum size of data structure string and bytes"));
    }

    #[allow(dead_code)]
    #[derive(Debug, Deserialize)]
    enum RecursiveEnum {
        Next(Box<RecursiveEnum>),
        End,
    }

    fn recursive_enum_chain(in_array: bool) -> (Vec<u8>, usize) {
        // {"Next": <pointer to this map>}
        let mut buf = vec![0xe1, 0x44, b'N', b'e', b'x', b't'];
        append_pointer(&mut buf, 0);
        if !in_array {
            return (buf, 0);
        }
        let start = buf.len();
        buf.extend_from_slice(&[0x01, 0x04]); // one-element array
        append_pointer(&mut buf, 0);
        (buf, start)
    }

    #[test]
    fn newtype_enum_counts_one_level_per_map() {
        run_on_bounded_stack(|| {
            let depth = usize::from(super::MAXIMUM_DATA_STRUCTURE_DEPTH);
            let tag = b"\xe1\x44Next";
            let mut buf = tag.repeat(depth + 1);
            buf.extend_from_slice(b"\x43End");

            decode_enum_at::<RecursiveEnum>(&buf, tag.len()).unwrap();
            let err = decode_enum_at::<RecursiveEnum>(&buf, 0).unwrap_err();
            assert!(err.to_string().contains("maximum data structure depth"));
        });
    }

    #[test]
    fn recursive_newtype_enum_is_depth_bounded() {
        run_on_bounded_stack(|| {
            let (buf, start) = recursive_enum_chain(false);
            let mut decoder = Decoder::new(&buf, start);
            let err = RecursiveEnum::deserialize(&mut decoder).unwrap_err();

            assert!(err
                .to_string()
                .contains("exceeded maximum data structure depth"));
        });
    }

    #[test]
    fn recursive_newtype_enum_inside_array_is_depth_bounded() {
        run_on_bounded_stack(|| {
            let (buf, start) = recursive_enum_chain(true);
            let mut decoder = Decoder::new(&buf, start);
            let err = Vec::<RecursiveEnum>::deserialize(&mut decoder).unwrap_err();

            assert!(err
                .to_string()
                .contains("exceeded maximum data structure depth"));
        });
    }

    #[derive(Debug, Deserialize)]
    struct NestedHashMap(#[allow(dead_code)] std::collections::HashMap<String, NestedHashMap>);
    #[derive(Debug, Deserialize)]
    struct NestedArray(#[allow(dead_code)] Vec<NestedArray>);

    #[derive(Debug, Deserialize)]
    struct NestedMap {
        #[allow(dead_code)]
        a: Option<Box<NestedMap>>,
    }

    /// `depth` nested arrays, each holding the next. The innermost is empty.
    fn nested_arrays(depth: usize) -> Vec<u8> {
        let mut buf = [0x01, 0x04].repeat(depth - 1); // one-element array
        buf.extend_from_slice(&[0x00, 0x04]); // empty array
        buf
    }

    /// `depth` nested maps, each holding the next under the key "a". The
    /// innermost map is `innermost`.
    fn nested_maps(depth: usize, innermost: &[u8]) -> Vec<u8> {
        let mut buf = [0xe1, 0x41, b'a'].repeat(depth - 1);
        buf.extend_from_slice(innermost);
        buf
    }

    /// Pointer and array pairs, each adding two levels. The innermost array
    /// holds `innermost` as its one element, or nothing.
    fn nested_pointer_arrays(pairs: usize, innermost: Option<&[u8]>) -> Vec<u8> {
        let mut buf = Vec::new();
        for pair in 0..pairs {
            let target = pair * 4 + 2;
            // One-byte pointer offsets stop at 2047.
            assert!(target < 2048);
            buf.extend_from_slice(&[0x20 | (target >> 8) as u8, target as u8]);
            if pair + 1 < pairs || innermost.is_some() {
                buf.extend_from_slice(&[0x01, 0x04]);
            } else {
                buf.extend_from_slice(&[0x00, 0x04]);
            }
        }
        buf.extend_from_slice(innermost.unwrap_or_default());
        buf
    }

    /// Spawned threads, including test threads, default to 2 MiB stacks, and
    /// builds with debug assertions check against that. Setting it here keeps
    /// the check independent of RUST_MIN_STACK. Builds without debug
    /// assertions force the decoder's inlining, and an unoptimized one needs
    /// about 3 MiB, so they get 4 MiB.
    fn run_on_bounded_stack(f: impl FnOnce() + Send + 'static) {
        let mib = if cfg!(debug_assertions) { 2 } else { 4 };
        std::thread::Builder::new()
            .stack_size(mib * 1024 * 1024)
            .spawn(f)
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn maximum_depth_fits_bounded_stack() {
        run_on_bounded_stack(|| {
            let depth = usize::from(super::MAXIMUM_DATA_STRUCTURE_DEPTH);
            let arrays = nested_arrays(depth);
            let maps = nested_maps(depth, &[0xe0]);
            // Ignored values have their own, lower skip limit. Put the deepest
            // skip below the deepest typed map.
            let mut ignored = vec![0xe1, 0x41, b'x'];
            ignored.extend(nested_arrays(usize::from(
                super::MAXIMUM_SKIPPED_DATA_STRUCTURE_DEPTH,
            )));
            let maps_with_ignored = nested_maps(depth, &ignored);
            let pointers = nested_pointer_arrays(depth / 2, None);

            for buf in [&arrays, &maps, &pointers] {
                serde_json::Value::deserialize(&mut Decoder::new(buf, 0)).unwrap();
                RawValue::deserialize(&mut Decoder::new(buf, 0)).unwrap();
            }
            NestedArray::deserialize(&mut Decoder::new(&arrays, 0)).unwrap();
            NestedArray::deserialize(&mut Decoder::new(&pointers, 0)).unwrap();
            NestedMap::deserialize(&mut Decoder::new(&maps, 0)).unwrap();
            NestedMap::deserialize(&mut Decoder::new(&maps_with_ignored, 0)).unwrap();
            NestedHashMap::deserialize(&mut Decoder::new(&maps, 0)).unwrap();
            serde::de::IgnoredAny::deserialize(&mut Decoder::new(
                &nested_arrays(usize::from(super::MAXIMUM_SKIPPED_DATA_STRUCTURE_DEPTH)),
                0,
            ))
            .unwrap();
            serde::de::IgnoredAny::deserialize(&mut Decoder::new(
                &nested_maps(
                    usize::from(super::MAXIMUM_SKIPPED_DATA_STRUCTURE_DEPTH),
                    &[0xe0],
                ),
                0,
            ))
            .unwrap();
        });
    }

    #[test]
    fn malformed_scalar_sizes_rejected_when_skipping() {
        // Each buffer has a full declared payload so only the invalid scalar
        // size check triggers, reporting the payload offset (1).
        let cases: &[(&[u8], &str)] = &[
            // 7-byte double (type 3, size 7)
            (&[0x67, 0, 0, 0, 0, 0, 0, 0], "double of size 7"),
            // 3-byte uint16 (type 5, size 3)
            (&[0xa3, 0, 0, 0], "u16 of size 3"),
            // 5-byte uint32 (type 6, size 5)
            (&[0xc5, 0, 0, 0, 0, 0], "u32 of size 5"),
        ];
        for &(buf, expected_msg) in cases {
            let err = serde::de::IgnoredAny::deserialize(&mut Decoder::new(buf, 0)).unwrap_err();
            assert!(
                matches!(
                    *err,
                    MaxMindDbError::InvalidDatabase {
                        offset: Some(1),
                        ..
                    }
                ),
                "unexpected error for {expected_msg}: {err:?}"
            );
            assert!(
                err.to_string().contains(expected_msg),
                "expected '{expected_msg}' in error '{err}'"
            );
        }
    }

    #[test]
    fn ignored_inline_and_extended_length_boundaries() {
        // Exercise the 28-byte (inline fast path) vs 29-byte (extended length)
        // boundary for both strings (type 2 = 0x40) and byte arrays (type 4 = 0x80),
        // verifying that a following scalar decodes at the exact continuation offset.
        for type_bits in [0x40_u8, 0x80_u8] {
            for len in [28_usize, 29_usize] {
                // 2-element array: [skipped string/bytes, u16(42)]
                let mut buf = vec![0x02, 0x04];
                if len < 29 {
                    buf.push(type_bits | (len as u8));
                } else {
                    buf.push(type_bits | 29);
                    buf.push((len - 29) as u8);
                }
                buf.resize(buf.len() + len, b'x');

                // Truncated payload must fail.
                assert!(serde::de::IgnoredAny::deserialize(&mut Decoder::new(
                    &buf[2..buf.len() - 1],
                    0
                ))
                .is_err());

                // Append u16(42) and verify exact cursor advance across the skipped value.
                buf.extend_from_slice(&[0xa1, 42]);
                let (_, trailing): (serde::de::IgnoredAny, u16) =
                    Deserialize::deserialize(&mut Decoder::new(&buf, 0)).unwrap();
                assert_eq!(trailing, 42);
            }
        }
    }

    #[test]
    fn depth_limit_applies_before_the_stack_runs_out() {
        run_on_bounded_stack(|| {
            let depth = usize::from(super::MAXIMUM_DATA_STRUCTURE_DEPTH) + 1;
            let arrays = nested_arrays(depth);
            let maps = nested_maps(depth, &[0xe0]);
            // One level past the skip limit, under the deepest allowed map.
            let mut ignored = vec![0xe1, 0x41, b'x'];
            ignored.extend(nested_arrays(
                usize::from(super::MAXIMUM_SKIPPED_DATA_STRUCTURE_DEPTH) + 1,
            ));
            let maps_with_ignored = nested_maps(depth - 1, &ignored);
            // 256 pairs plus one empty array: 513 levels.
            let pointers = nested_pointer_arrays(depth / 2, Some(&[0x00, 0x04]));
            let errors = [
                serde_json::Value::deserialize(&mut Decoder::new(&pointers, 0)).unwrap_err(),
                RawValue::deserialize(&mut Decoder::new(&pointers, 0)).unwrap_err(),
                NestedArray::deserialize(&mut Decoder::new(&pointers, 0)).unwrap_err(),
                serde_json::Value::deserialize(&mut Decoder::new(&arrays, 0)).unwrap_err(),
                serde_json::Value::deserialize(&mut Decoder::new(&maps, 0)).unwrap_err(),
                RawValue::deserialize(&mut Decoder::new(&arrays, 0)).unwrap_err(),
                RawValue::deserialize(&mut Decoder::new(&maps, 0)).unwrap_err(),
                NestedArray::deserialize(&mut Decoder::new(&arrays, 0)).unwrap_err(),
                NestedMap::deserialize(&mut Decoder::new(&maps, 0)).unwrap_err(),
                NestedMap::deserialize(&mut Decoder::new(&maps_with_ignored, 0)).unwrap_err(),
                NestedHashMap::deserialize(&mut Decoder::new(&maps, 0)).unwrap_err(),
            ];
            for error in errors {
                assert!(
                    error
                        .to_string()
                        .contains("exceeded maximum data structure depth"),
                    "unexpected error: {error}"
                );
                assert!(matches!(*error, MaxMindDbError::InvalidDatabase { .. }));
            }
        });
    }

    #[derive(Debug, Deserialize, PartialEq)]
    enum DataEnum {
        N(u32),
        T(u32, u32),
        S { a: u32 },
        U,
    }

    #[derive(Debug, Deserialize, PartialEq)]
    struct EnumField {
        e: DataEnum,
    }

    fn decode_enum_at<'de, T: Deserialize<'de>>(
        buf: &'de [u8],
        start: usize,
    ) -> Result<T, super::DecoderError> {
        let mut decoder = Decoder::new(buf, start);
        T::deserialize(&mut decoder)
    }

    #[test]
    fn enum_unit_variant_decodes_from_string() {
        let buf = [0x41, b'U'];
        assert_eq!(decode_enum_at::<DataEnum>(&buf, 0).unwrap(), DataEnum::U);
    }

    #[test]
    fn enum_names_support_identifier_and_string_seeds() {
        struct Name<K>(K);

        impl<'de, K: DeserializeSeed<'de>> Visitor<'de> for Name<K> {
            type Value = K::Value;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("an enum variant")
            }

            fn visit_enum<A: serde::de::EnumAccess<'de>>(
                self,
                access: A,
            ) -> Result<Self::Value, A::Error> {
                let (name, variant) = access.variant_seed(self.0)?;
                serde::de::VariantAccess::unit_variant(variant)?;
                Ok(name)
            }
        }

        for buf in [&b"\x41U"[..], b"\xe1\x41U\xa1\x01"] {
            let mut decoder = Decoder::new(buf, 0);
            let name = decoder
                .deserialize_enum("Kind", &["U"], Name(RawIdentifierSeed))
                .unwrap();
            assert_eq!(name, b"U");
            assert_eq!(decoder.offset(), buf.len());

            let mut decoder = Decoder::new(buf, 0);
            let name = decoder
                .deserialize_enum("Kind", &["U"], Name(std::marker::PhantomData::<&str>))
                .unwrap();
            assert_eq!(name, "U");
            assert_eq!(decoder.offset(), buf.len());
        }
    }

    #[test]
    fn enum_at_end_of_input_returns_an_error() {
        let err = decode_enum_at::<DataEnum>(&[], 0).unwrap_err();
        assert!(matches!(*err, MaxMindDbError::InvalidDatabase { .. }));

        let err = decode_enum_at::<EnumField>(b"\xe1\x41e", 0).unwrap_err();
        assert!(matches!(*err, MaxMindDbError::InvalidDatabase { .. }));
    }

    #[test]
    fn enum_unit_variant_checks_extended_string_bounds() {
        #[derive(Debug, Deserialize, PartialEq)]
        enum Kind {
            #[serde(rename = "abcdefghijklmnopqrstuvwxyz123")]
            Long,
        }

        let buf = b"\x5d\x00abcdefghijklmnopqrstuvwxyz123";
        for limit in [0, 1, buf.len() - 1] {
            let mut decoder = Decoder::new_with_limit(buf, 0, limit);
            let err = Kind::deserialize(&mut decoder).unwrap_err();
            assert!(matches!(*err, MaxMindDbError::InvalidDatabase { .. }));
        }
        assert_eq!(decode_enum_at::<Kind>(buf, 0).unwrap(), Kind::Long);
    }

    #[test]
    fn enum_data_variants_decode_from_single_entry_map() {
        // {"N": 5}
        let buf = [0xe1, 0x41, b'N', 0xc1, 0x05];
        assert_eq!(decode_enum_at::<DataEnum>(&buf, 0).unwrap(), DataEnum::N(5));

        // {"T": [1, 2]}
        let buf = [0xe1, 0x41, b'T', 0x02, 0x04, 0xc1, 0x01, 0xc1, 0x02];
        assert_eq!(
            decode_enum_at::<DataEnum>(&buf, 0).unwrap(),
            DataEnum::T(1, 2)
        );

        // {"S": {"a": 3}}
        let buf = [0xe1, 0x41, b'S', 0xe1, 0x41, b'a', 0xc1, 0x03];
        assert_eq!(
            decode_enum_at::<DataEnum>(&buf, 0).unwrap(),
            DataEnum::S { a: 3 }
        );
    }

    #[test]
    fn enum_variants_inside_array_stay_inside_array() {
        // [{"N": 5}, "U"] followed by an unrelated uint32 7
        let buf = [
            0x02, 0x04, 0xe1, 0x41, b'N', 0xc1, 0x05, 0x41, b'U', 0xc1, 0x07,
        ];
        let mut decoder = Decoder::new(&buf, 0);
        let decoded = Vec::<DataEnum>::deserialize(&mut decoder).unwrap();
        assert_eq!(decoded, vec![DataEnum::N(5), DataEnum::U]);
        assert_eq!(decoder.offset(), buf.len() - 2);
    }

    #[test]
    fn enum_variants_follow_pointers_and_restore_continuation() {
        // A pointer to the variant name, followed by the inline payload.
        let buf = [0x41, b'N', 0xe1, 0x20, 0, 0xc1, 5];
        assert_eq!(decode_enum_at::<DataEnum>(&buf, 2).unwrap(), DataEnum::N(5));

        // Offset 0: {"N": 5}. Offset 5: "U".
        let mut buf = vec![0xe1, 0x41, b'N', 0xc1, 0x05, 0x41, b'U'];
        let start = buf.len();
        // [pointer to {"N": 5}, pointer to "U", "U"]
        buf.extend_from_slice(&[0x03, 0x04]);
        append_pointer(&mut buf, 0);
        append_pointer(&mut buf, 5);
        buf.extend_from_slice(&[0x41, b'U']);

        let decoded = decode_enum_at::<Vec<DataEnum>>(&buf, start).unwrap();
        assert_eq!(decoded, vec![DataEnum::N(5), DataEnum::U, DataEnum::U]);
    }

    #[test]
    fn enum_data_variant_from_string_is_rejected() {
        // An array with a declared length of 2 holding "N", 5, followed
        // outside the array by "N", 7. The payload must not be read from
        // the next value in the stream.
        let buf = [0x02, 0x04, 0x41, b'N', 0xc1, 0x05, 0x41, b'N', 0xc1, 0x07];
        let err = decode_enum_at::<Vec<DataEnum>>(&buf, 0).unwrap_err();
        assert!(matches!(*err, MaxMindDbError::Decoding { .. }));
        assert!(err
            .to_string()
            .contains("expected a single-entry map for an enum variant with data"));

        // {"e": "N"} followed by an unrelated uint32 9.
        let buf = [0xe1, 0x41, b'e', 0x41, b'N', 0xc1, 0x09];
        let err = decode_enum_at::<EnumField>(&buf, 0).unwrap_err();
        assert!(err
            .to_string()
            .contains("expected a single-entry map for an enum variant with data"));

        for variant in *b"TS" {
            let buf = [0x41, variant];
            let err = decode_enum_at::<DataEnum>(&buf, 0).unwrap_err();
            assert!(err
                .to_string()
                .contains("expected a single-entry map for an enum variant with data"));
        }
    }

    #[test]
    fn enum_unit_variant_decodes_from_index() {
        // The index of `U` encoded as uint16, uint32, and uint64.
        for buf in [&[0xa1, 3][..], &[0xc1, 3], &[1, 2, 3]] {
            assert_eq!(decode_enum_at::<DataEnum>(buf, 0).unwrap(), DataEnum::U);
        }

        // Serde's derive rejects int32 and uint128 indices.
        for buf in [[1, 1, 3], [1, 3, 3]] {
            let err = decode_enum_at::<DataEnum>(&buf, 0).unwrap_err();
            assert!(matches!(*err, MaxMindDbError::Decoding { .. }));
        }
    }

    #[test]
    fn enum_names_must_be_utf8_strings() {
        #[derive(Debug, Deserialize)]
        enum Kind {
            U,
            #[serde(other)]
            Unknown,
        }

        for start in [0, 2] {
            // The same value inline and through a pointer.
            let err = decode_enum_at::<Kind>(b"\x81U\x20\x00", start).unwrap_err();
            assert!(matches!(*err, MaxMindDbError::Decoding { .. }));
            let err = decode_enum_at::<Kind>(b"\x41\xff\x20\x00", start).unwrap_err();
            assert!(matches!(
                *err,
                MaxMindDbError::InvalidDatabase {
                    offset: Some(2),
                    ..
                }
            ));
            let unknown = decode_enum_at::<Kind>(b"\x41Z\x20\x00", start).unwrap();
            assert!(matches!(unknown, Kind::Unknown));
        }
    }

    #[test]
    fn enum_unit_variant_in_map_form_skips_payload() {
        #[derive(Debug, Deserialize, PartialEq)]
        enum Kind {
            A,
            #[serde(other)]
            Unknown,
        }

        // A catch-all may accept unknown names, but the key must be UTF-8.
        let buf = [0xe1, 0x41, 0xff, 0xa1, 1, 0xe1, 0x20, 1, 0xa1, 1];
        for start in [0, 5] {
            let err = decode_enum_at::<Kind>(&buf, start).unwrap_err();
            assert!(matches!(
                *err,
                MaxMindDbError::InvalidDatabase {
                    offset: Some(3),
                    ..
                }
            ));
        }

        // [{"Z": [1, {"x": 2}]}, "A"]: an unknown data variant from a newer
        // database falls back to the catch-all, and the payload is skipped.
        let buf = [
            0x02, 0x04, 0xe1, 0x41, b'Z', 0x02, 0x04, 0xc1, 0x01, 0xe1, 0x41, b'x', 0xc1, 0x02,
            0x41, b'A',
        ];
        let mut decoder = Decoder::new(&buf, 0);
        let decoded = Vec::<Kind>::deserialize(&mut decoder).unwrap();
        assert_eq!(decoded, vec![Kind::Unknown, Kind::A]);
        assert_eq!(decoder.offset(), buf.len());

        // {"U": 1}: a known unit variant in map form.
        let buf = [0xe1, 0x41, b'U', 0xc1, 0x01];
        assert_eq!(decode_enum_at::<DataEnum>(&buf, 0).unwrap(), DataEnum::U);
    }

    #[test]
    fn enum_rejects_other_encodings() {
        // {"N": 5, "U": 1}: more than one entry.
        let buf = [0xe2, 0x41, b'N', 0xc1, 0x05, 0x41, b'U', 0xc1, 0x01];
        let err = decode_enum_at::<DataEnum>(&buf, 0).unwrap_err();
        assert!(err.to_string().contains("got a map with 2 entries"));

        // {}: no entries.
        let buf = [0xe0];
        let err = decode_enum_at::<DataEnum>(&buf, 0).unwrap_err();
        assert!(err.to_string().contains("got a map with 0 entries"));

        // ["U"]: an array is not an enum encoding.
        let buf = [0x01, 0x04, 0x41, b'U'];
        let err = decode_enum_at::<DataEnum>(&buf, 0).unwrap_err();
        assert!(err.to_string().contains("invalid type: sequence"));

        // An unknown variant name in either form.
        for buf in [&[0x41, b'X'][..], &[0xe1, 0x41, b'X', 0xc1, 0x01][..]] {
            let err = decode_enum_at::<DataEnum>(buf, 0).unwrap_err();
            assert!(err.to_string().contains("unknown variant"));
        }
    }

    #[test]
    fn verification_bounds_overlapping_string_scans() {
        // Each header is also valid ASCII inside preceding string payloads.
        // Distinct target offsets defeat the exact-target cache.
        let size = 65_821 + 65_536;
        let mut buf = [0x5f, 0x01, 0x00, 0x00].repeat(64);
        buf.resize(buf.len() + size, b'a');
        let mut state = VerificationState::new(buf.len());
        let allowance = state.work_remaining;
        for index in 0..8 {
            Decoder::new(&buf, index * 4)
                .skip_value_for_verification(&mut state)
                .unwrap();
        }
        assert_eq!(state.work_remaining, allowance - 8 * (size + 1));

        let mut decoder = Decoder::new(&buf, 8 * 4);
        let err = decoder.skip_value_for_verification(&mut state).unwrap_err();
        assert!(matches!(
            *err,
            MaxMindDbError::ResourceLimit {
                offset: Some(36),
                ..
            }
        ));
        // The rejected string was neither scanned nor cached; only its visit
        // was charged, and its cursor still points to the start of the payload.
        assert_eq!(state.work_remaining, allowance - 8 * (size + 1) - 1);
        assert_eq!(decoder.offset(), 36);
        assert_eq!(state.validated.len(), 8);
        assert!(state.active.is_empty());
    }

    #[test]
    fn verification_bounds_repeated_inline_traversal_across_roots() {
        let mut buf = [0x01, 0x04].repeat(64); // nested one-element arrays
        buf.extend_from_slice(&[0x00, 0x07]); // false
        let mut state = VerificationState::new(buf.len());
        // Successive roots start inside earlier arrays. Inline children aren't
        // cached, so even without string scans their repeated visits need a cap.
        let err = (0..64)
            .try_for_each(|index| {
                Decoder::new(&buf, index * 2).skip_value_for_verification(&mut state)
            })
            .unwrap_err();
        assert!(matches!(*err, MaxMindDbError::ResourceLimit { .. }));
        assert_eq!(state.work_remaining, 0);
        assert!(state.active.is_empty());
    }

    #[test]
    #[cfg_attr(miri, ignore = "too slow under Miri")]
    fn verification_allows_large_nonoverlapping_payloads() {
        let size = super::MAXIMUM_DATA_STRUCTURE_BYTES + 1;
        let mut buf = vec![0x5f];
        buf.extend_from_slice(&((size - 65_821) as u32).to_be_bytes()[1..]);
        buf.resize(buf.len() + size, b'a');
        let mut state = VerificationState::new(buf.len());
        Decoder::new(&buf, 0)
            .skip_value_for_verification(&mut state)
            .unwrap();
    }

    #[test]
    fn verification_work_allowance_does_not_overflow() {
        let mut state = VerificationState::new(usize::MAX);
        assert_eq!(state.work_remaining, usize::MAX);
        state.charge(usize::MAX, 0).unwrap();
        assert!(matches!(
            state.charge(1, 0).map_err(|error| *error),
            Err(MaxMindDbError::ResourceLimit { .. })
        ));
        assert_eq!(state.work_remaining, 0);
    }

    #[test]
    fn test_verification_rejects_invalid_bool_size() {
        // Extended bool type with an invalid size value of two.
        let mut decoder = Decoder::new(&[0x02, 0x07], 0);
        let err = decoder
            .skip_value_for_verification(&mut VerificationState::new(decoder.buf.len()))
            .unwrap_err();

        assert!(matches!(*err, MaxMindDbError::InvalidDatabase { .. }));
    }

    #[test]
    fn test_verification_rejects_and_does_not_cache_invalid_utf8() {
        let buf = [0x41, 0xff];
        let mut state = VerificationState::new(buf.len());

        for _ in 0..2 {
            let mut decoder = Decoder::new(&buf, 0);
            let err = decoder.skip_value_for_verification(&mut state).unwrap_err();

            assert!(matches!(*err, MaxMindDbError::InvalidDatabase { .. }));
            assert!(err.to_string().contains("invalid UTF-8"));
            assert!(state.validated.is_empty());
            assert!(state.active.is_empty());
        }

        #[cfg(not(feature = "unsafe-str-decode"))]
        {
            let mut decoder = Decoder::new(&buf, 0);
            let err = String::deserialize(&mut decoder).unwrap_err();
            assert!(err.to_string().contains("invalid UTF-8"));
        }
    }

    fn append_pointer(buf: &mut Vec<u8>, target: usize) {
        assert!(target < 2048);
        buf.push(0x20 | ((target >> 8) as u8));
        buf.push(target as u8);
    }

    #[test]
    fn test_verification_caches_shared_pointer_targets() {
        // A false boolean leaf followed by arrays containing two pointers to
        // the preceding value. Without caching, verification work doubles at
        // every level even though the encoded graph grows only linearly.
        let mut buf = vec![0x00, 0x07];
        let mut target = 0;
        const LEVELS: usize = 20;

        for _ in 0..LEVELS {
            let array = buf.len();
            buf.extend_from_slice(&[0x02, 0x04]);
            append_pointer(&mut buf, target);
            append_pointer(&mut buf, target);
            target = array;
        }

        let mut decoder = Decoder::new(&buf, target);
        let mut state = VerificationState::new(buf.len());
        decoder.skip_value_for_verification(&mut state).unwrap();

        assert_eq!(state.validated.len(), LEVELS + 1);
        assert!(state.active.is_empty());
    }

    /// Builds one-element arrays that each hold a pointer to the next array,
    /// ending in `terminal`. Returns the buffer and each array's offset, first
    /// link first. A link adds two skip-depth levels: the array and its pointer.
    fn pointer_linked_arrays(links: usize, terminal: &[u8]) -> (Vec<u8>, Vec<usize>) {
        let mut buf = terminal.to_vec();
        let mut offsets = Vec::with_capacity(links);
        let mut target = 0;
        for _ in 0..links {
            let array = buf.len();
            buf.extend_from_slice(&[0x01, 0x04]);
            append_pointer(&mut buf, target);
            offsets.push(array);
            target = array;
        }
        offsets.reverse();
        (buf, offsets)
    }

    fn verify_roots(buf: &[u8], roots: &[usize]) -> super::DecodeResult<VerificationState> {
        let mut state = VerificationState::new(buf.len());
        for &root in roots {
            Decoder::new(buf, root).skip_value_for_verification(&mut state)?;
        }
        Ok(state)
    }

    #[test]
    fn verification_allows_cached_targets_that_fit_the_skip_depth() {
        // 64 links ending in a scalar are exactly 128 levels deep. The middle
        // link is 64 levels deep and sits 64 levels below the first.
        let (buf, offsets) = pointer_linked_arrays(64, &[0x00, 0x07]);
        let (first, middle) = (offsets[0], offsets[32]);
        for roots in [[first, middle], [middle, first]] {
            let state = verify_roots(&buf, &roots).unwrap();
            assert_eq!(state.validated[&(first as u32)], 128);
            assert_eq!(state.validated[&(middle as u32)], 64);
            assert!(state.active.is_empty());
        }
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn verification_rejects_offsets_beyond_32_bits() {
        let too_large = usize::try_from(u64::from(u32::MAX) + 1).unwrap();
        assert_eq!(VerificationState::key(u32::MAX as usize).unwrap(), u32::MAX);
        let err = VerificationState::key(too_large).unwrap_err();
        assert!(err.to_string().contains("does not fit in 32 bits"), "{err}");
    }

    #[test]
    fn verification_keeps_the_deepest_sibling() {
        let mut buf = vec![0x41, b'x'];
        let shared = buf.len();
        // The first child reaches level three. The pointer to "x" reaches two.
        buf.extend_from_slice(&[0x02, 0x04]);
        buf.extend(nested_arrays(2));
        append_pointer(&mut buf, 0);

        let root = buf.len();
        buf.extend([0x01, 0x04].repeat(125));
        append_pointer(&mut buf, shared);

        // Check both a fresh and a cached pointer to "x". Skipping the first
        // array reduces the depth from 129 to the verification limit of 128.
        for roots in [&[shared][..], &[0, shared]] {
            let mut state = verify_roots(&buf, roots).unwrap();
            Decoder::new(&buf, root + 2)
                .skip_value_for_verification(&mut state)
                .unwrap();
            let err = Decoder::new(&buf, root)
                .skip_value_for_verification(&mut state)
                .unwrap_err();
            assert!(err.to_string().contains("maximum data structure depth"));
        }
    }

    #[test]
    fn verification_rechecks_depth_of_cached_pointer_targets() {
        // Ending in a one-element array adds one level, for 129 in total. The
        // middle link alone is 65 levels deep and valid as a root, but the
        // first link reaches it 64 levels down, one level past the limit.
        let (buf, offsets) = pointer_linked_arrays(64, &[0x01, 0x04, 0x00, 0x07]);
        let (first, middle) = (offsets[0], offsets[32]);
        verify_roots(&buf, &[middle]).unwrap();
        // Before the depth of cached targets was rechecked, verifying the
        // middle first let the first link pass.
        for roots in [[first, middle], [middle, first]] {
            let err = verify_roots(&buf, &roots).map(|_| ()).unwrap_err();
            assert!(err
                .to_string()
                .contains("exceeded maximum data structure depth"));
            if roots[0] == middle {
                // A cached target that is too deep is reported at its offset.
                assert!(matches!(
                    *err,
                    MaxMindDbError::InvalidDatabase { offset: Some(offset), .. } if offset == middle
                ));
            } else {
                assert!(matches!(*err, MaxMindDbError::InvalidDatabase { .. }));
            }
        }
    }

    fn verify_buffer(buf: &[u8], roots: &[usize]) -> DecodeResult<()> {
        let mut state = VerificationState::new(buf.len());
        let result = roots
            .iter()
            .try_for_each(|&root| Decoder::new(buf, root).skip_value_for_verification(&mut state));
        // Errors must not leave offsets marked as in progress.
        assert!(state.active.is_empty());
        result
    }

    fn assert_invalid_database(result: DecodeResult<()>, message: &str) {
        let err = result.unwrap_err();
        assert!(
            matches!(*err, MaxMindDbError::InvalidDatabase { .. }),
            "unexpected error: {err}"
        );
        assert!(err.to_string().contains(message), "unexpected error: {err}");
    }

    #[test]
    fn test_verification_accepts_root_pointer() {
        // A data record may itself be a pointer to a non-pointer value.
        let mut buf = vec![0x00, 0x07]; // false
        append_pointer(&mut buf, 0);
        verify_buffer(&buf, &[2]).unwrap();
    }

    #[test]
    fn test_verification_rejects_pointer_chains() {
        // An array whose element points to a pointer to false.
        let mut buf = vec![0x00, 0x07];
        append_pointer(&mut buf, 0);
        buf.extend_from_slice(&[0x01, 0x04]);
        append_pointer(&mut buf, 2);
        let err = verify_buffer(&buf, &[4]).unwrap_err();
        // Reported just past the target pointer's control byte.
        assert!(
            matches!(
                *err,
                MaxMindDbError::InvalidDatabase {
                    offset: Some(3),
                    ..
                }
            ),
            "unexpected error: {err}"
        );
        assert!(err
            .to_string()
            .contains("pointer points to another pointer"));

        // A root pointer to a pointer.
        assert_invalid_database(
            verify_buffer(&buf, &[6]),
            "pointer points to another pointer",
        );
    }

    #[test]
    fn test_verification_rejects_pointer_to_verified_root_pointer() {
        // The root pointer at offset 2 is valid by itself. A later pointer to
        // it must still fail even though verification already visited it.
        let mut buf = vec![0x00, 0x07];
        append_pointer(&mut buf, 0);
        buf.extend_from_slice(&[0x01, 0x04]);
        append_pointer(&mut buf, 2);
        assert_invalid_database(
            verify_buffer(&buf, &[2, 4]),
            "pointer points to another pointer",
        );
    }

    #[test]
    fn test_verification_accepts_inline_and_pointer_string_keys() {
        // "a", then a map with an inline "b" key and a pointer to "a".
        let mut buf = vec![0x41, b'a'];
        buf.extend_from_slice(&[0xe2, 0x41, b'b', 0x00, 0x07]);
        append_pointer(&mut buf, 0);
        buf.extend_from_slice(&[0x00, 0x07]);
        verify_buffer(&buf, &[0, 2]).unwrap();
        // The key target is checked the first time through the map, too.
        verify_buffer(&buf, &[2]).unwrap();
    }

    #[test]
    fn test_verification_rejects_key_pointer_to_invalid_utf8() {
        // A string with invalid UTF-8, then a map whose key points to it.
        let mut buf = vec![0x41, 0xff, 0xe1];
        append_pointer(&mut buf, 0);
        buf.extend_from_slice(&[0x00, 0x07]);
        let mut state = VerificationState::new(buf.len());
        for _ in 0..2 {
            let err = Decoder::new(&buf, 2)
                .skip_value_for_verification(&mut state)
                .unwrap_err();
            assert!(
                err.to_string().contains("invalid UTF-8"),
                "unexpected error: {err}"
            );
            assert!(state.validated.is_empty());
            assert!(state.active.is_empty());
        }
    }

    #[test]
    fn test_verification_rejects_non_string_map_keys() {
        // A map with an inline uint32 key.
        let buf = [0xe1, 0xc1, 0x05, 0x00, 0x07];
        assert_invalid_database(
            verify_buffer(&buf, &[0]),
            "expected string map key, got type 6",
        );

        // A map with an inline map key.
        let buf = [0xe1, 0xe0, 0x00, 0x07];
        assert_invalid_database(
            verify_buffer(&buf, &[0]),
            "expected string map key, got type 7",
        );
    }

    #[test]
    fn test_verification_rejects_pointer_to_non_string_map_key() {
        // A uint32, then a map whose key points to it. Verifying the uint32
        // first must not let the cached target pass as a key.
        let mut buf = vec![0xc1, 0x05];
        buf.push(0xe1);
        append_pointer(&mut buf, 0);
        buf.extend_from_slice(&[0x00, 0x07]);
        assert_invalid_database(
            verify_buffer(&buf, &[0, 2]),
            "expected string map key, got type 6",
        );
        let err = verify_buffer(&buf, &[2]).unwrap_err();
        assert!(
            matches!(
                *err,
                MaxMindDbError::InvalidDatabase {
                    offset: Some(5),
                    ..
                }
            ),
            "unexpected error: {err}"
        );
        assert!(err
            .to_string()
            .contains("expected string map key, got type 6"));

        // A key pointing to an extended-type value (false).
        let mut buf = vec![0x00, 0x07, 0xe1];
        append_pointer(&mut buf, 0);
        buf.extend_from_slice(&[0x00, 0x07]);
        assert_invalid_database(
            verify_buffer(&buf, &[2]),
            "expected string map key, got type 14",
        );
    }

    #[test]
    fn test_verification_reports_unknown_map_key_types() {
        // An inline key with extended type 7 + 0xff.
        let buf = [0xe1, 0x00, 0xff, 0x00, 0x07];
        assert_invalid_database(verify_buffer(&buf, &[0]), "unknown data type: 262");

        // A key pointing to an unknown type.
        let mut buf = vec![0x00, 0xff, 0xe1];
        append_pointer(&mut buf, 0);
        buf.extend_from_slice(&[0x00, 0x07]);
        assert_invalid_database(verify_buffer(&buf, &[2]), "unknown data type: 262");
    }

    #[test]
    fn test_verification_reports_truncated_map_key_target() {
        // A key pointing to an extended control byte at the end of the
        // buffer. The bounds error keeps its own offset.
        let mut buf = vec![0xe1];
        append_pointer(&mut buf, 5);
        buf.extend_from_slice(&[0x00, 0x07, 0x00]);
        let err = verify_buffer(&buf, &[0]).unwrap_err();
        assert!(
            matches!(
                *err,
                MaxMindDbError::InvalidDatabase {
                    offset: Some(6),
                    ..
                }
            ),
            "unexpected error: {err}"
        );
        assert!(err.to_string().contains("unexpected end of buffer"));
    }

    #[test]
    fn test_verification_reports_key_type_before_truncated_size() {
        // A key pointing to a uint32 whose size byte is missing. The control
        // byte already shows that the key is not a string.
        let mut buf = vec![0xe1];
        append_pointer(&mut buf, 5);
        buf.extend_from_slice(&[0x00, 0x07, 0xdd]);
        let err = verify_buffer(&buf, &[0]).unwrap_err();
        assert!(
            matches!(
                *err,
                MaxMindDbError::InvalidDatabase {
                    offset: Some(3),
                    ..
                }
            ),
            "unexpected error: {err}"
        );
        assert!(err
            .to_string()
            .contains("expected string map key, got type 6"));

        // The same truncated uint32 as an inline key.
        assert_invalid_database(
            verify_buffer(&[0xe1, 0xdd], &[0]),
            "expected string map key, got type 6",
        );
    }

    #[test]
    fn test_verification_reports_unknown_key_target_at_target() {
        fn assert_unknown_type_at(buf: &[u8], offset: usize) {
            let err = verify_buffer(buf, &[0]).unwrap_err();
            assert!(
                matches!(
                    *err,
                    MaxMindDbError::InvalidDatabase { offset: Some(o), .. } if o == offset
                ),
                "unexpected error: {err}"
            );
            assert!(err.to_string().contains("unknown data type: 39"));
        }

        // Both pointers target extended type 39. The corrupt target is
        // reported just past its size bytes, whether it is reached as a key
        // or as a value.
        for (target, size_len) in [(&[0x00, 0x20][..], 0), (&[0x1d, 0x20, 0x05][..], 1)] {
            let mut key = vec![0xe1];
            append_pointer(&mut key, 3);
            key.extend_from_slice(target);
            assert_unknown_type_at(&key, 5 + size_len);

            let mut value = vec![0xe1, 0x41, b'a'];
            append_pointer(&mut value, 5);
            value.extend_from_slice(target);
            assert_unknown_type_at(&value, 7 + size_len);
        }

        // With its size byte missing, the target gives the same bounds error
        // either way.
        let mut key = vec![0xe1];
        append_pointer(&mut key, 3);
        key.extend_from_slice(&[0x1d, 0x20]);
        let mut value = vec![0xe1, 0x41, b'a'];
        append_pointer(&mut value, 5);
        value.extend_from_slice(&[0x1d, 0x20]);
        let key_err = verify_buffer(&key, &[0]).unwrap_err().to_string();
        let value_err = verify_buffer(&value, &[0]).unwrap_err().to_string();
        for err in [key_err, value_err] {
            assert!(err.ends_with("unexpected end of buffer"), "{err}");
        }
    }

    #[test]
    fn test_verification_counts_key_pointers_like_value_pointers() {
        // "a", then `nesting` one-element arrays around a map that reaches "a"
        // through a pointer, either as its key or as its value. Both pointers
        // add one skip-depth level, whether or not "a" is already cached.
        fn nested_map(nesting: usize, key_pointer: bool) -> (Vec<u8>, usize) {
            let mut buf = vec![0x41, b'a'];
            let root = buf.len();
            for _ in 0..nesting {
                buf.extend_from_slice(&[0x01, 0x04]);
            }
            buf.push(0xe1);
            if key_pointer {
                append_pointer(&mut buf, 0);
                buf.extend_from_slice(&[0x00, 0x07]);
            } else {
                buf.extend_from_slice(&[0x41, b'k']);
                append_pointer(&mut buf, 0);
            }
            (buf, root)
        }

        for key_pointer in [false, true] {
            let (buf, root) = nested_map(126, key_pointer);
            verify_buffer(&buf, &[root]).unwrap();
            verify_buffer(&buf, &[0, root]).unwrap();

            let (buf, root) = nested_map(127, key_pointer);
            for roots in [&[root][..], &[0, root]] {
                assert_depth_limit_error(verify_buffer(&buf, roots));
            }
        }
    }

    fn assert_depth_limit_error(result: DecodeResult<()>) {
        let err = result.unwrap_err();
        assert!(
            err.to_string()
                .contains("exceeded maximum data structure depth"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_verification_rejects_map_key_pointer_chain() {
        // "a", a pointer to it, then a map whose key points to that pointer.
        let mut buf = vec![0x41, b'a'];
        append_pointer(&mut buf, 0);
        buf.push(0xe1);
        append_pointer(&mut buf, 2);
        buf.extend_from_slice(&[0x00, 0x07]);
        let err = verify_buffer(&buf, &[4]).unwrap_err();
        // Reported just past the target pointer's control byte, as for value
        // pointers.
        assert!(
            matches!(
                *err,
                MaxMindDbError::InvalidDatabase {
                    offset: Some(3),
                    ..
                }
            ),
            "unexpected error: {err}"
        );
        assert!(err
            .to_string()
            .contains("pointer points to another pointer"));
    }

    #[test]
    fn test_verification_rejects_data_pointer_cycles() {
        // Two single-element arrays whose values point to each other.
        let mut buf = vec![0x01, 0x04];
        append_pointer(&mut buf, 4);
        buf.extend_from_slice(&[0x01, 0x04]);
        append_pointer(&mut buf, 0);

        let mut decoder = Decoder::new(&buf, 0);
        let err = decoder
            .skip_value_for_verification(&mut VerificationState::new(decoder.buf.len()))
            .unwrap_err();

        assert!(matches!(*err, MaxMindDbError::InvalidDatabase { .. }));
        assert!(err.to_string().contains("cyclic data pointer"));
    }
}
