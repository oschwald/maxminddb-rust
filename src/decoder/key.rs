//! Reuse the bytes read while checking a map key or enum name.

use super::{DecodeResult, Decoder, DecoderError};
use serde::de::{DeserializeSeed, Deserializer, Visitor};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum KeyKind {
    Typed,
    Dynamic,
    Variant,
}

impl<'de> Decoder<'de> {
    #[inline]
    pub(super) fn deserialize_key<K: DeserializeSeed<'de>>(
        &mut self,
        kind: KeyKind,
        seed: K,
    ) -> DecodeResult<K::Value> {
        let start = self.current_ptr;
        let remaining = self.payload_remaining;
        let bytes = self.read_key_bytes(kind)?;
        let after = self.payload_remaining;
        let result = seed.deserialize(KeyDeserializer {
            decoder: self,
            bytes,
            start,
            remaining,
        });
        if kind == KeyKind::Dynamic {
            self.payload_remaining = self.payload_remaining.min(after);
        }
        result
    }
}

struct KeyDeserializer<'a, 'de> {
    decoder: &'a mut Decoder<'de>,
    bytes: &'de [u8],
    start: usize,
    remaining: u32,
}

impl<'a, 'de> KeyDeserializer<'a, 'de> {
    fn rewind(self) -> &'a mut Decoder<'de> {
        self.decoder.current_ptr = self.start;
        self.decoder.payload_remaining = self.remaining;
        self.decoder
    }
}

// Other seed types need the decoder's usual type and visitor dispatch.
macro_rules! delegate {
    ($($method:ident $(($($arg:ident: $ty:ty),*))?;)*) => {
        $(
            #[inline]
            fn $method<V: Visitor<'de>>(self, $($($arg: $ty,)*)? visitor: V) -> DecodeResult<V::Value> {
                self.rewind().$method($($($arg,)*)? visitor)
            }
        )*
    };
}

impl<'de> Deserializer<'de> for KeyDeserializer<'_, 'de> {
    type Error = DecoderError;

    #[inline]
    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> DecodeResult<V::Value> {
        visitor.visit_borrowed_bytes(self.bytes)
    }

    #[inline]
    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> DecodeResult<V::Value> {
        // A string consumes the full key, including the identifier allowance.
        // Let the decoder report errors at the original payload or pointer.
        if self.bytes.len() <= self.remaining as usize && !self.decoder.at_depth_limit() {
            if let Some(key) = self.decoder.string_from_bytes(self.bytes) {
                self.decoder.payload_remaining = self.remaining - self.bytes.len() as u32;
                return visitor.visit_borrowed_str(key);
            }
        }
        self.rewind().deserialize_str(visitor)
    }

    #[inline]
    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> DecodeResult<V::Value> {
        self.deserialize_str(visitor)
    }

    fn is_human_readable(&self) -> bool {
        self.decoder.is_human_readable()
    }

    delegate! {
        deserialize_any;
        deserialize_bool;
        deserialize_i8;
        deserialize_i16;
        deserialize_i32;
        deserialize_i64;
        deserialize_i128;
        deserialize_u8;
        deserialize_u16;
        deserialize_u32;
        deserialize_u64;
        deserialize_u128;
        deserialize_f32;
        deserialize_f64;
        deserialize_char;
        deserialize_bytes;
        deserialize_byte_buf;
        deserialize_option;
        deserialize_unit;
        deserialize_unit_struct(name: &'static str);
        deserialize_newtype_struct(name: &'static str);
        deserialize_seq;
        deserialize_tuple(len: usize);
        deserialize_tuple_struct(name: &'static str, len: usize);
        deserialize_map;
        deserialize_struct(name: &'static str, fields: &'static [&'static str]);
        deserialize_enum(name: &'static str, variants: &'static [&'static str]);
        deserialize_ignored_any;
    }
}
