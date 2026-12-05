//! Minimal raw DEFLATE (RFC 1951) decompressor — zero dependencies.
//!
//! Used by the in-memory archive X-Ray ([`crate::archive`]) so ZIP and gzip
//! entries can be expanded entirely in RAM, never touching the disk.
//! Supports all three block types: stored, fixed Huffman and dynamic
//! Huffman, with a hard output cap that doubles as part of the zip-bomb
//! shield.

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum InflError {
    #[error("deflate stream truncated")]
    Truncated,
    #[error("invalid deflate Huffman code")]
    InvalidCode,
    #[error("output limit reached (possible decompression bomb)")]
    OutputLimit,
    #[error("invalid deflate block header")]
    InvalidBlock,
}

/// Bit reader consuming an LSB-first bitstream (DEFLATE convention).
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit: u32,
    acc: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader {
            data,
            pos: 0,
            bit: 0,
            acc: 0,
        }
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Result<u32, InflError> {
        while self.bit < n {
            let byte = *self.data.get(self.pos).ok_or(InflError::Truncated)?;
            self.pos += 1;
            self.acc |= (byte as u32) << self.bit;
            self.bit += 8;
        }
        let mask = (1u32 << n) - 1;
        let val = self.acc & mask;
        self.acc >>= n;
        self.bit -= n;
        Ok(val)
    }

    #[inline]
    fn read_bit(&mut self) -> Result<u32, InflError> {
        self.read_bits(1)
    }

    /// Discard bits until the reader is byte-aligned.
    fn align_byte(&mut self) {
        let drop = self.bit % 8;
        self.acc >>= drop;
        self.bit -= drop;
    }
}

/// Canonical Huffman table built from code lengths (RFC 1951 §3.2.2).
struct Huffman {
    /// counts[len] = number of codes of that length
    counts: [u16; 16],
    /// symbols sorted by (length, symbol)
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Huffman, InflError> {
        if lengths.len() > 288 {
            return Err(InflError::InvalidCode);
        }
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l > 15 {
                return Err(InflError::InvalidCode);
            }
            counts[l as usize] += 1;
        }
        counts[0] = 0; // unused lengths carry no codes
                       // Check over-subscription / incomplete tree is tolerated for the
                       // distance tree (single-symbol edge case); oversubscription errors.
        let mut left = 1i32;
        for len in 1..16 {
            left <<= 1;
            left -= counts[len] as i32;
            if left < 0 {
                return Err(InflError::InvalidCode);
            }
        }
        let mut symbols = Vec::with_capacity(lengths.len());
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols.push(sym as u16);
            }
        }
        // symbols already in symbol order; canonical order groups by length
        // preserving symbol order within a length — sort stably by length.
        symbols.sort_by_key(|&s| lengths[s as usize]);
        Ok(Huffman { counts, symbols })
    }

    #[inline]
    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, InflError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= br.read_bit()? as i32;
            let count = self.counts[len] as i32;
            if code - first < count {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(InflError::InvalidCode)
    }
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn fixed_lit() -> Huffman {
    let mut lengths = [0u8; 288];
    for (i, l) in lengths.iter_mut().enumerate() {
        *l = match i {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    // Infallible: static, well-formed length set.
    Huffman::new(&lengths).expect("fixed literal tree is valid")
}

fn fixed_dist() -> Huffman {
    let lengths = [5u8; 30];
    Huffman::new(&lengths).expect("fixed distance tree is valid")
}

/// Decompress a raw DEFLATE stream, refusing to produce more than
/// `max_output` bytes (zip-bomb shield).
pub fn inflate(data: &[u8], max_output: usize) -> Result<Vec<u8>, InflError> {
    let mut br = BitReader::new(data);
    let mut out: Vec<u8> =
        Vec::with_capacity(data.len().saturating_mul(3).min(max_output).min(4096));

    loop {
        let bfinal = br.read_bit()?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                br.align_byte();
                let len = br.read_bits(16)? as usize;
                let nlen = br.read_bits(16)? as usize;
                if len != (!nlen & 0xFFFF) {
                    return Err(InflError::InvalidBlock);
                }
                // Copy directly from the source bytes (byte-aligned).
                for _ in 0..len {
                    if out.len() >= max_output {
                        return Err(InflError::OutputLimit);
                    }
                    let b = *br.data.get(br.pos).ok_or(InflError::Truncated)?;
                    br.pos += 1;
                    out.push(b);
                }
            }
            1 | 2 => {
                let (lit, dist) = if btype == 1 {
                    (fixed_lit(), fixed_dist())
                } else {
                    read_dynamic_tables(&mut br)?
                };
                inflate_block(&mut br, &lit, &dist, &mut out, max_output)?;
            }
            _ => return Err(InflError::InvalidBlock),
        }
        if bfinal == 1 {
            break;
        }
    }
    Ok(out)
}

fn read_dynamic_tables(br: &mut BitReader<'_>) -> Result<(Huffman, Huffman), InflError> {
    const HLIT: usize = 5;
    const HDIST: usize = 5;
    const HCLEN: usize = 4;
    let hlit = br.read_bits(HLIT as u32)? as usize + 257;
    let hdist = br.read_bits(HDIST as u32)? as usize + 1;
    let hclen = br.read_bits(HCLEN as u32)? as usize + 4;
    if hlit > 288 || hdist > 30 {
        return Err(InflError::InvalidCode);
    }
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let mut cl_lengths = [0u8; 19];
    for i in 0..hclen {
        cl_lengths[ORDER[i]] = br.read_bits(3)? as u8;
    }
    let cl = Huffman::new(&cl_lengths)?;

    let mut lengths = vec![0u8; hlit + hdist];
    let mut i = 0usize;
    while i < lengths.len() {
        let sym = cl.decode(br)?;
        match sym {
            0..=15 => {
                lengths[i] = sym as u8;
                i += 1;
            }
            16 => {
                if i == 0 {
                    return Err(InflError::InvalidCode);
                }
                let prev = lengths[i - 1];
                let rep = 3 + br.read_bits(2)? as usize;
                for _ in 0..rep {
                    if i >= lengths.len() {
                        return Err(InflError::InvalidCode);
                    }
                    lengths[i] = prev;
                    i += 1;
                }
            }
            17 => {
                let zeros = 3 + br.read_bits(3)? as usize;
                i += zeros;
                if i > lengths.len() {
                    return Err(InflError::InvalidCode);
                }
            }
            18 => {
                let zeros = 11 + br.read_bits(7)? as usize;
                i += zeros;
                if i > lengths.len() {
                    return Err(InflError::InvalidCode);
                }
            }
            _ => return Err(InflError::InvalidCode),
        }
    }
    let lit = Huffman::new(&lengths[..hlit])?;
    let dist = Huffman::new(&lengths[hlit..])?;
    Ok((lit, dist))
}

fn inflate_block(
    br: &mut BitReader<'_>,
    lit: &Huffman,
    dist: &Huffman,
    out: &mut Vec<u8>,
    max_output: usize,
) -> Result<(), InflError> {
    loop {
        let sym = lit.decode(br)?;
        if sym < 256 {
            if out.len() >= max_output {
                return Err(InflError::OutputLimit);
            }
            out.push(sym as u8);
            continue;
        }
        if sym == 256 {
            return Ok(());
        }
        let li = sym as usize - 257;
        if li >= LENGTH_BASE.len() {
            return Err(InflError::InvalidCode);
        }
        let length = LENGTH_BASE[li] as usize + br.read_bits(LENGTH_EXTRA[li] as u32)? as usize;
        let dsym = dist.decode(br)? as usize;
        if dsym >= DIST_BASE.len() {
            return Err(InflError::InvalidCode);
        }
        let distance = DIST_BASE[dsym] as usize + br.read_bits(DIST_EXTRA[dsym] as u32)? as usize;
        if distance > out.len() {
            return Err(InflError::InvalidCode);
        }
        if out.len() + length > max_output {
            return Err(InflError::OutputLimit);
        }
        let start = out.len() - distance;
        for k in 0..length {
            let b = out[start + k];
            out.push(b);
        }
    }
}

/// Fixed-Huffman DEFLATE compressor for literal-only runs.
///
/// Not used by the scanner itself; it exists so tests (and the gzip round
/// trip) can *produce* valid deflate streams offline without vendoring a
/// compression library. Emits one final fixed block.
pub fn deflate_literals(data: &[u8]) -> Vec<u8> {
    let mut bits: Vec<u8> = Vec::with_capacity(data.len() * 2 + 8);
    let mut cur = 0u32;
    let mut nbits = 0u32;
    let push = |bits: &mut Vec<u8>, cur: &mut u32, nbits: &mut u32, val: u32, len: u32| {
        *cur |= val << *nbits;
        *nbits += len;
        while *nbits >= 8 {
            bits.push((*cur & 0xFF) as u8);
            *cur >>= 8;
            *nbits -= 8;
        }
    };
    // BFINAL=1, BTYPE=01 (fixed Huffman)
    push(&mut bits, &mut cur, &mut nbits, 0b011, 3);
    for &b in data {
        let sym = b as u32;
        // Fixed literal codes: 0..=143 -> 8 bits 0x30..=0xBF,
        // 144..=255 -> 9 bits 0x190..=0x1FF (RFC 1951 §3.2.6).
        let (code, len) = if sym <= 143 {
            (0x30 + sym, 8u32)
        } else {
            (0x190 + (sym - 144), 9)
        };
        // Huffman codes are emitted MSB-first.
        for i in (0..len).rev() {
            push(&mut bits, &mut cur, &mut nbits, (code >> i) & 1, 1);
        }
    }
    // End-of-block symbol 256: 7-bit code 0x000
    push(&mut bits, &mut cur, &mut nbits, 0, 7);
    if nbits > 0 {
        bits.push((cur & 0xFF) as u8);
    }
    bits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_block_roundtrip() {
        // BFINAL=1, BTYPE=00, LEN=5, NLEN=0xFFFA, "hello"
        let stream = [0x01, 0x05, 0x00, 0xFA, 0xFF, b'h', b'e', b'l', b'l', b'o'];
        let out = inflate(&stream, 1024).expect("stored block inflates");
        assert_eq!(out, b"hello");
    }

    #[test]
    fn fixed_huffman_roundtrip() {
        let payload = b"The quick brown fox jumps over the lazy dog. 0123456789";
        let compressed = deflate_literals(payload);
        let out = inflate(&compressed, 1 << 20).expect("fixed block inflates");
        assert_eq!(out, payload);
    }

    #[test]
    fn fixed_huffman_high_bytes_roundtrip() {
        // Bytes >= 144 use the 9-bit fixed codes.
        let payload: Vec<u8> = (0u8..=255).collect();
        let compressed = deflate_literals(&payload);
        let out = inflate(&compressed, 1 << 20).expect("9-bit codes inflate");
        assert_eq!(out, payload);
    }

    #[test]
    fn output_cap_trips_bomb_shield() {
        let payload = vec![b'A'; 4096];
        let compressed = deflate_literals(&payload);
        let err = inflate(&compressed, 100).unwrap_err();
        assert_eq!(err, InflError::OutputLimit);
    }

    #[test]
    fn truncated_stream_errors() {
        let err = inflate(&[0x01, 0x05], 1024).unwrap_err();
        assert!(matches!(
            err,
            InflError::Truncated | InflError::InvalidBlock
        ));
    }
}
