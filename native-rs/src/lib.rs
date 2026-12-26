// Cherry Native - Rust FFI acceleration kernels.
//
// These `extern "C"` entry points are consumed by the C++ core through
// `include/cherry/core/native_rs.h`. They provide SIMD-friendly, bounds-checked
// implementations of the hottest analysis loops (entropy, histograms, string
// scanning, checksums) that are compiled to a static library and linked in.

use std::slice;

/// Shannon entropy over a byte slice, in bits/byte (0..8).
///
/// # Safety
/// `data` must point to `len` readable bytes (or be null when `len == 0`).
#[no_mangle]
pub unsafe extern "C" fn cherry_entropy(data: *const u8, len: usize) -> f64 {
    if data.is_null() || len == 0 {
        return 0.0;
    }
    let bytes = slice::from_raw_parts(data, len);
    let mut freq = [0u64; 256];
    for &b in bytes {
        freq[b as usize] += 1;
    }
    let n = len as f64;
    let mut ent = 0.0f64;
    for &c in freq.iter() {
        if c == 0 {
            continue;
        }
        let p = c as f64 / n;
        ent -= p * p.log2();
    }
    ent
}

/// Fill a 256-entry byte histogram. `out` must have room for 256 u64 values.
///
/// # Safety
/// `data` -> `len` readable bytes; `out` -> 256 writable u64 slots.
#[no_mangle]
pub unsafe extern "C" fn cherry_byte_histogram(data: *const u8, len: usize, out: *mut u64) {
    if out.is_null() {
        return;
    }
    let hist = slice::from_raw_parts_mut(out, 256);
    for slot in hist.iter_mut() {
        *slot = 0;
    }
    if data.is_null() || len == 0 {
        return;
    }
    let bytes = slice::from_raw_parts(data, len);
    for &b in bytes {
        hist[b as usize] += 1;
    }
}

/// Count printable ASCII runs of at least `min_len` characters.
///
/// # Safety
/// `data` -> `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn cherry_count_strings(data: *const u8, len: usize, min_len: usize) -> usize {
    if data.is_null() || len == 0 {
        return 0;
    }
    let bytes = slice::from_raw_parts(data, len);
    let mut count = 0usize;
    let mut run = 0usize;
    for &b in bytes {
        let printable = (0x20..0x7F).contains(&b) || b == b'\t' || b == b'\n' || b == b'\r';
        if printable {
            run += 1;
        } else {
            if run >= min_len {
                count += 1;
            }
            run = 0;
        }
    }
    if run >= min_len {
        count += 1;
    }
    count
}

/// CRC-32 (IEEE 802.3) of a byte slice.
///
/// # Safety
/// `data` -> `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn cherry_crc32(data: *const u8, len: usize) -> u32 {
    if data.is_null() || len == 0 {
        return 0;
    }
    let bytes = slice::from_raw_parts(data, len);
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Count occurrences of a 1..8 byte pattern (used for opcode / signature scans).
/// Returns the number of matches and, if `first_out` is non-null, the offset of
/// the first match (or usize::MAX when none).
///
/// # Safety
/// `data` -> `len` readable bytes; `pat` -> `pat_len` (1..=8) readable bytes.
#[no_mangle]
pub unsafe extern "C" fn cherry_find_pattern(
    data: *const u8,
    len: usize,
    pat: *const u8,
    pat_len: usize,
    first_out: *mut usize,
) -> usize {
    if data.is_null() || pat.is_null() || pat_len == 0 || pat_len > 8 || len < pat_len {
        return 0;
    }
    let hay = slice::from_raw_parts(data, len);
    let needle = slice::from_raw_parts(pat, pat_len);
    let mut count = 0usize;
    let mut first = usize::MAX;
    let mut i = 0usize;
    while i + pat_len <= hay.len() {
        if &hay[i..i + pat_len] == needle {
            if count == 0 {
                first = i;
            }
            count += 1;
            i += pat_len;
        } else {
            i += 1;
        }
    }
    if !first_out.is_null() {
        *first_out = first;
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_uniform_is_8() {
        let data: Vec<u8> = (0..=255).collect();
        let e = unsafe { cherry_entropy(data.as_ptr(), data.len()) };
        assert!((e - 8.0).abs() < 1e-9);
    }

    #[test]
    fn entropy_constant_is_0() {
        let data = [0xAAu8; 1024];
        let e = unsafe { cherry_entropy(data.as_ptr(), data.len()) };
        assert!(e.abs() < 1e-9);
    }
}
