//! Fast UTF-8 validation for decoded MaxMind DB strings.

/// Validates `buf[start..start + len]` as UTF-8 and returns it as `&str`.
///
/// Uses an in-bounds 16-byte window inside `buf` on x86_64 when available so
/// short strings avoid length-switch branches and validate non-ASCII UTF-8
/// with a branchless SSSE3 block check.
///
/// # Safety
/// `start + len <= buf.len()`.
#[inline(always)]
pub(super) unsafe fn str_from_buf(buf: &[u8], start: usize, len: usize) -> Option<&str> {
    let bytes = buf.get_unchecked(start..start + len);

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        if x86::is_valid_utf8_in_buf(buf, start, len) {
            Some(std::str::from_utf8_unchecked(bytes))
        } else {
            None
        }
    }

    #[cfg(not(all(target_arch = "x86_64", not(miri))))]
    {
        str_from_bytes(bytes)
    }
}

#[inline(always)]
pub(super) fn str_from_bytes(bytes: &[u8]) -> Option<&str> {
    if is_ascii(bytes) {
        // SAFETY: ASCII is valid UTF-8.
        return Some(unsafe { std::str::from_utf8_unchecked(bytes) });
    }
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        if bytes.len() >= 16 && std::is_x86_feature_detected!("ssse3") {
            // SAFETY: SSSE3 support was just verified.
            if unsafe { x86::validate_slice_ssse3(bytes) } {
                return Some(unsafe { std::str::from_utf8_unchecked(bytes) });
            }
            return None;
        }
    }
    std::str::from_utf8(bytes).ok()
}

#[inline]
pub(super) fn is_ascii(bytes: &[u8]) -> bool {
    // Overlapping word reads cover short strings without a byte-by-byte tail.
    match bytes.len() {
        4..=7 => {
            let first = u32::from_ne_bytes(bytes[..4].try_into().unwrap());
            let last = u32::from_ne_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
            (first | last) & 0x8080_8080 == 0
        }
        8..=16 => {
            let first = u64::from_ne_bytes(bytes[..8].try_into().unwrap());
            let last = u64::from_ne_bytes(bytes[bytes.len() - 8..].try_into().unwrap());
            (first | last) & 0x8080_8080_8080_8080 == 0
        }
        _ => bytes.is_ascii(),
    }
}

#[cfg(all(target_arch = "x86_64", not(miri)))]
mod x86 {
    use std::arch::x86_64::{
        __m128i, _mm_alignr_epi8, _mm_and_si128, _mm_cmpeq_epi8, _mm_cmpgt_epi8, _mm_loadu_si128,
        _mm_movemask_epi8, _mm_or_si128, _mm_set1_epi8, _mm_setr_epi8, _mm_setzero_si128,
        _mm_shuffle_epi8, _mm_srli_epi16, _mm_subs_epu8, _mm_xor_si128,
    };

    static ZERO_MASK: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ];

    /// Validates `buf[start..start + len]` using SSE2 for ASCII and SSSE3 for
    /// non-ASCII UTF-8. Caller guarantees `start + len <= buf.len()`.
    #[inline(always)]
    pub(super) unsafe fn is_valid_utf8_in_buf(buf: &[u8], start: usize, len: usize) -> bool {
        let buf_len = buf.len();
        if len <= 16 && buf_len >= 16 && start <= buf_len - 16 {
            let raw = _mm_loadu_si128(buf.as_ptr().add(start).cast::<__m128i>());
            let mask = _mm_loadu_si128(ZERO_MASK.as_ptr().add(16 - len).cast::<__m128i>());
            let v = _mm_and_si128(raw, mask);
            if _mm_movemask_epi8(v) == 0 {
                return true;
            }
            if std::is_x86_feature_detected!("ssse3") {
                return validate_16_ssse3(v, len == 16);
            }
            return std::str::from_utf8(buf.get_unchecked(start..start + len)).is_ok();
        }
        if (17..=32).contains(&len) && buf_len >= 32 && start <= buf_len - 32 {
            let v0 = _mm_loadu_si128(buf.as_ptr().add(start).cast::<__m128i>());
            let raw1 = _mm_loadu_si128(buf.as_ptr().add(start + 16).cast::<__m128i>());
            let mask1 = _mm_loadu_si128(ZERO_MASK.as_ptr().add(32 - len).cast::<__m128i>());
            let v1 = _mm_and_si128(raw1, mask1);
            if _mm_movemask_epi8(_mm_or_si128(v0, v1)) == 0 {
                return true;
            }
            if std::is_x86_feature_detected!("ssse3") {
                return validate_32_ssse3(v0, v1, len == 32);
            }
            return std::str::from_utf8(buf.get_unchecked(start..start + len)).is_ok();
        }
        let bytes = buf.get_unchecked(start..start + len);
        if super::is_ascii(bytes) {
            return true;
        }
        if len >= 16 && std::is_x86_feature_detected!("ssse3") {
            return validate_slice_ssse3(bytes);
        }
        std::str::from_utf8(bytes).is_ok()
    }

    #[target_feature(enable = "ssse3")]
    unsafe fn validate_16_ssse3(v: __m128i, check_tail: bool) -> bool {
        let mut err = check_block_ssse3(v, _mm_setzero_si128());
        if check_tail {
            err = _mm_or_si128(err, check_incomplete_tail(v));
        }
        is_zero(err)
    }

    #[target_feature(enable = "ssse3")]
    unsafe fn validate_32_ssse3(v0: __m128i, v1: __m128i, check_tail: bool) -> bool {
        let mut err = check_block_ssse3(v0, _mm_setzero_si128());
        err = _mm_or_si128(err, check_block_ssse3(v1, v0));
        if check_tail {
            err = _mm_or_si128(err, check_incomplete_tail(v1));
        }
        is_zero(err)
    }

    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn validate_slice_ssse3(bytes: &[u8]) -> bool {
        let mut prev = _mm_setzero_si128();
        let mut err = _mm_setzero_si128();
        let mut ptr = bytes.as_ptr();
        let mut rem = bytes.len();

        while rem >= 16 {
            let v = _mm_loadu_si128(ptr.cast::<__m128i>());
            if _mm_movemask_epi8(v) == 0 {
                // Pure ASCII block: only fails if `prev` ended with an incomplete sequence.
                err = _mm_or_si128(err, check_incomplete_tail(prev));
            } else {
                err = _mm_or_si128(err, check_block_ssse3(v, prev));
            }
            prev = v;
            ptr = ptr.add(16);
            rem -= 16;
        }

        if rem > 0 {
            let mut tail = [0u8; 16];
            std::ptr::copy_nonoverlapping(ptr, tail.as_mut_ptr(), rem);
            let v = _mm_loadu_si128(tail.as_ptr().cast::<__m128i>());
            err = _mm_or_si128(err, check_block_ssse3(v, prev));
        } else {
            err = _mm_or_si128(err, check_incomplete_tail(prev));
        }

        is_zero(err)
    }

    // Keiser-Lemire 16-byte lookup UTF-8 error check for `input` following `prev`.
    // Returns a vector that is all-zero iff every byte transition within `input`
    // (and across the `prev` -> `input` boundary) is valid. An incomplete
    // multi-byte lead sequence at the end of `input` (e.g. trailing `0xFF`)
    // produces zero here and must be caught by a subsequent block or
    // `check_incomplete_tail`.
    #[target_feature(enable = "ssse3")]
    #[inline]
    unsafe fn check_block_ssse3(input: __m128i, prev: __m128i) -> __m128i {
        let zero = _mm_setzero_si128();
        let prev1 = _mm_alignr_epi8(input, prev, 15);
        let prev2 = _mm_alignr_epi8(input, prev, 14);
        let prev3 = _mm_alignr_epi8(input, prev, 13);

        // Error bit assignments:
        // 0x01 TOO_SHORT, 0x02 TOO_LONG, 0x04 OVERLONG_3, 0x08 SURROGATE,
        // 0x10 OVERLONG_2, 0x20 OVERLONG_4, 0x40 TOO_LARGE_1000, 0x80 TOO_LARGE.
        let byte_1_high_table = _mm_setr_epi8(
            0x02,
            0x02,
            0x02,
            0x02,
            0x02,
            0x02,
            0x02,
            0x02,
            0x02,
            0x02,
            0x02,
            0x02,
            0x11,
            0x01,
            0x0D,
            0xE1u8 as i8,
        );
        let byte_1_low_table = _mm_setr_epi8(
            0x37,
            0x13,
            0x03,
            0x03,
            0x43,
            0x83u8 as i8,
            0x83u8 as i8,
            0x83u8 as i8,
            0x83u8 as i8,
            0x83u8 as i8,
            0x83u8 as i8,
            0x83u8 as i8,
            0x83u8 as i8,
            0x8Bu8 as i8,
            0x83u8 as i8,
            0x83u8 as i8,
        );
        let byte_2_high_table = _mm_setr_epi8(
            0x91u8 as i8,
            0x91u8 as i8,
            0x91u8 as i8,
            0x91u8 as i8,
            0x91u8 as i8,
            0x91u8 as i8,
            0x91u8 as i8,
            0x91u8 as i8,
            0xB6u8 as i8,
            0xD6u8 as i8,
            0xDAu8 as i8,
            0xDAu8 as i8,
            0x91u8 as i8,
            0x91u8 as i8,
            0x91u8 as i8,
            0x91u8 as i8,
        );

        let low_nibble = _mm_set1_epi8(0x0F);
        let prev1_hi = _mm_and_si128(_mm_srli_epi16(prev1, 4), low_nibble);
        let prev1_lo = _mm_and_si128(prev1, low_nibble);
        let input_hi = _mm_and_si128(_mm_srli_epi16(input, 4), low_nibble);

        let b1h = _mm_shuffle_epi8(byte_1_high_table, prev1_hi);
        let b1l = _mm_shuffle_epi8(byte_1_low_table, prev1_lo);
        let b2h = _mm_shuffle_epi8(byte_2_high_table, input_hi);
        let sc = _mm_and_si128(_mm_and_si128(b1h, b1l), b2h);

        let is_3rd = _mm_subs_epu8(prev2, _mm_set1_epi8(0xDFu8 as i8));
        let is_4th = _mm_subs_epu8(prev3, _mm_set1_epi8(0xEFu8 as i8));
        let must23 = _mm_cmpgt_epi8(_mm_or_si128(is_3rd, is_4th), zero);
        let must23_bit = _mm_and_si128(must23, _mm_set1_epi8(0x02));
        _mm_xor_si128(sc, must23_bit)
    }

    #[target_feature(enable = "ssse3")]
    #[inline]
    unsafe fn check_incomplete_tail(block: __m128i) -> __m128i {
        let max_tail = _mm_setr_epi8(
            0xFFu8 as i8,
            0xFFu8 as i8,
            0xFFu8 as i8,
            0xFFu8 as i8,
            0xFFu8 as i8,
            0xFFu8 as i8,
            0xFFu8 as i8,
            0xFFu8 as i8,
            0xFFu8 as i8,
            0xFFu8 as i8,
            0xFFu8 as i8,
            0xFFu8 as i8,
            0xFFu8 as i8,
            0xEFu8 as i8,
            0xDFu8 as i8,
            0xBFu8 as i8,
        );
        _mm_subs_epu8(block, max_tail)
    }

    #[target_feature(enable = "ssse3")]
    #[inline]
    unsafe fn is_zero(v: __m128i) -> bool {
        _mm_movemask_epi8(_mm_cmpeq_epi8(v, _mm_setzero_si128())) == 0xFFFF
    }
}

#[cfg(test)]
mod tests {
    use super::{is_ascii, str_from_buf, str_from_bytes};

    fn check_all_paths(input: &[u8]) {
        let expected = std::str::from_utf8(input).ok();
        assert_eq!(
            str_from_bytes(input),
            expected,
            "str_from_bytes({input:x?})"
        );
        assert_eq!(is_ascii(input), input.is_ascii(), "is_ascii({input:x?})");

        // Exact buffer end at offset 0 (no trailing padding available).
        // SAFETY: `0 + input.len() == input.len()`.
        assert_eq!(
            unsafe { str_from_buf(input, 0, input.len()) },
            expected,
            "str_from_buf exact ({input:x?})"
        );

        // Exact buffer end at offset 1, including exact 16-byte and 32-byte
        // allocation boundaries where `start + len == buf.len()`.
        let mut offset_exact = Vec::with_capacity(input.len() + 1);
        offset_exact.push(0xFF);
        offset_exact.extend_from_slice(input);
        // SAFETY: `1 + input.len() == offset_exact.len()`.
        assert_eq!(
            unsafe { str_from_buf(&offset_exact, 1, input.len()) },
            expected,
            "str_from_buf offset 1 exact ({input:x?})"
        );
        for total in [16usize, 32] {
            if input.len() < total {
                let mut exact_window = vec![0xFF; total];
                exact_window[1..1 + input.len()].copy_from_slice(input);
                // SAFETY: `1 + input.len() <= exact_window.len()`.
                assert_eq!(
                    unsafe { str_from_buf(&exact_window, 1, input.len()) },
                    expected,
                    "str_from_buf offset 1 in {total}-byte buf ({input:x?})"
                );
            }
        }

        // Non-zero invalid UTF-8 bytes immediately before and after the slice
        // to ensure masking never leaks surrounding buffer bytes.
        let mut padded = Vec::with_capacity(input.len() + 64);
        padded.extend_from_slice(&[0xFF, 0xFE, 0xC0, 0xED, 0xF5]);
        let start = padded.len();
        padded.extend_from_slice(input);
        padded.extend_from_slice(&[0x80, 0xFF, 0xED, 0xA0, 0x80, 0xF4, 0x90]);
        padded.resize(padded.len() + 48, 0xFF);
        // SAFETY: `start + input.len() <= padded.len()`.
        assert_eq!(
            unsafe { str_from_buf(&padded, start, input.len()) },
            expected,
            "str_from_buf padded ({input:x?})"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "too slow under Miri")]
    fn exhaustive_one_and_two_byte_sequences() {
        check_all_paths(&[]);
        for b0 in 0u8..=255 {
            check_all_paths(&[b0]);
        }
        for b0 in 0u8..=255 {
            for b1 in 0u8..=255 {
                check_all_paths(&[b0, b1]);
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "too slow under Miri")]
    fn boundary_three_and_four_byte_sequences() {
        let interesting = [
            0x00, 0x41, 0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0, 0xC1, 0xC2, 0xDF, 0xE0,
            0xE1, 0xEC, 0xED, 0xEE, 0xEF, 0xF0, 0xF1, 0xF3, 0xF4, 0xF5, 0xFF,
        ];
        for &b0 in &interesting {
            for &b1 in &interesting {
                for &b2 in &interesting {
                    check_all_paths(&[b0, b1, b2]);
                }
            }
        }
        for b0 in 0xEF_u8..=0xFF_u8 {
            for &b1 in &[0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0, 0xFF] {
                for &b2 in &[0x7F, 0x80, 0xBF, 0xC0] {
                    for &b3 in &[0x7F, 0x80, 0xBF, 0xC0] {
                        check_all_paths(&[b0, b1, b2, b3]);
                    }
                }
            }
        }
    }

    #[test]
    fn multi_block_boundaries_and_truncated_tails() {
        let samples: &[&[u8]] = &[
            b"United States",
            "America/Argentina/Buenos_Aires".as_bytes(),
            "アメリカ合衆国".as_bytes(),
            "Соединённые Штаты Америки".as_bytes(),
            "加利福尼亚州".as_bytes(),
            "États-Unis".as_bytes(),
            "😀😃😄😁😆😅😂🤣".as_bytes(),
            // Overlong and surrogate sequences
            &[0xC0, 0xAF],
            &[0xE0, 0x80, 0xAF],
            &[0xE0, 0x9F, 0xBF],
            &[0xED, 0xA0, 0x80],
            &[0xED, 0xBF, 0xBF],
            &[0xF0, 0x80, 0x80, 0xAF],
            &[0xF0, 0x8F, 0xBF, 0xBF],
            &[0xF4, 0x90, 0x80, 0x80],
            // Truncated sequences (including exact tail thresholds 0xC0 and 0xE0)
            &[0xC0],
            &[0xC2],
            &[0xE0, 0xA0],
            &[0xE2, 0x82],
            &[0xF0, 0x9F, 0x98],
            // Valid sequences right next to boundaries
            "\u{0080}\u{07FF}\u{0800}\u{D7FF}\u{E000}\u{FFFF}\u{10000}\u{10FFFF}".as_bytes(),
        ];

        // Place each sample at every prefix length 0..=40 so sequences straddle
        // 16-byte and 32-byte boundaries and end at exact lengths 16, 32, 48.
        let prefix_lens: Vec<usize> = if cfg!(miri) {
            vec![0, 1, 14, 15, 16, 31, 32]
        } else {
            (0..=40).collect()
        };
        let suffix_lens: &[usize] = if cfg!(miri) {
            &[1, 16]
        } else {
            &[1, 2, 3, 15, 16, 17]
        };
        for &sample in samples {
            for &prefix_len in &prefix_lens {
                let mut buf = vec![b'a'; prefix_len];
                buf.extend_from_slice(sample);
                check_all_paths(&buf);
                // Also test with trailing ASCII up to 16/32/48 boundary.
                for &suffix_len in suffix_lens {
                    let mut extended = buf.clone();
                    extended.resize(buf.len() + suffix_len, b'z');
                    check_all_paths(&extended);
                }
            }
        }
    }
}
