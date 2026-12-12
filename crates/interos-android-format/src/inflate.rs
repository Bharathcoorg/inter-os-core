// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Bounded DEFLATE decoder for Android APK container extraction.
//!
//! Provides bare-metal `no_std` RFC 1951 raw DEFLATE stream decompression
//! for compressed APK members (`classes.dex`, `AndroidManifest.xml`, assets)
//! with zero external third-party dependencies.
//!
//! Uses a 64-bit bit buffer and a 9-bit fast Huffman lookup table (1 KiB on stack)
//! with canonical fallback for 10..=15-bit codes.

use alloc::vec::Vec;

/// The largest Huffman code length DEFLATE permits.
const MAX_BITS: usize = 15;

/// Lookup table width for fast Huffman decoding (9 bits = 512 entries = 1 KiB).
const FAST_BITS: usize = 9;
const FAST_SIZE: usize = 1 << FAST_BITS;
const FAST_MASK: usize = FAST_SIZE - 1;

/// The number of literal/length symbols in a dynamic block.
const MAX_LIT_CODES: usize = 288;

/// The number of distance symbols a dynamic block can declare.
const MAX_DIST_CODES: usize = 32;

/// The order the code-length alphabet is transmitted in.
const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Length base values for symbols 257..=285.
const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59,
    67, 83, 99, 115, 131, 163, 195, 227, 258,
];

/// Extra bits for each length symbol.
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5,
    5, 5, 5, 0,
];

/// Distance base values for symbols 0..=29.
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513,
    769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];

/// Extra bits for each distance symbol.
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10,
    11, 11, 12, 12, 13, 13,
];

/// Why a DEFLATE stream could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InflateError {
    /// The input ended in the middle of a symbol or a stored block.
    Truncated,
    /// BTYPE is the reserved value 3.
    InvalidBlockType,
    /// A stored block's LEN and NLEN do not complement each other.
    InvalidStoredLength,
    /// A dynamic block declared a code that cannot be decoded.
    InvalidHuffman,
    /// A literal/length symbol outside the alphabet.
    InvalidSymbol,
    /// A distance points before the start of the output.
    InvalidDistance,
    /// The decoded body is larger than the caller's buffer.
    OutputLimit,
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u64,
    bitcount: u32,
}

impl<'a> BitReader<'a> {
    #[inline]
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bitbuf: 0,
            bitcount: 0,
        }
    }

    /// Refills `bitbuf` so it holds at least 56 bits whenever enough input remains.
    /// Guarantees all bits at positions `>= self.bitcount` are zero.
    #[inline(always)]
    fn refill(&mut self) {
        if self.bitcount < 56 {
            let remaining = self.data.len() - self.pos;
            if remaining >= 8 {
                let word = u64::from_le_bytes([
                    self.data[self.pos],
                    self.data[self.pos + 1],
                    self.data[self.pos + 2],
                    self.data[self.pos + 3],
                    self.data[self.pos + 4],
                    self.data[self.pos + 5],
                    self.data[self.pos + 6],
                    self.data[self.pos + 7],
                ]);
                let bytes_read = ((63 - self.bitcount) >> 3) as usize;
                let new_bitcount = self.bitcount + ((bytes_read as u32) << 3);
                self.bitbuf = (self.bitbuf | (word << self.bitcount)) & ((1u64 << new_bitcount) - 1);
                self.pos += bytes_read;
                self.bitcount = new_bitcount;
            } else {
                while self.bitcount <= 56 && self.pos < self.data.len() {
                    self.bitbuf |= (self.data[self.pos] as u64) << self.bitcount;
                    self.pos += 1;
                    self.bitcount += 8;
                }
            }
        }
    }

    /// Reads `count` bits least-significant bit first, as DEFLATE stores them.
    #[inline(always)]
    fn bits(&mut self, count: u8) -> Result<u32, InflateError> {
        let n = count as u32;
        if n == 0 {
            return Ok(0);
        }
        if self.bitcount < n {
            self.refill();
            if self.bitcount < n {
                return Err(InflateError::Truncated);
            }
        }
        let mask = (1u64 << n) - 1;
        let value = (self.bitbuf & mask) as u32;
        self.bitbuf >>= n;
        self.bitcount -= n;
        Ok(value)
    }

    /// Skips to the next byte boundary and returns buffered whole bytes to `pos`.
    #[inline]
    fn align(&mut self) {
        let discard = self.bitcount & 7;
        self.bitbuf >>= discard;
        self.bitcount -= discard;
        let buffered_bytes = (self.bitcount >> 3) as usize;
        self.pos -= buffered_bytes;
        self.bitbuf = 0;
        self.bitcount = 0;
    }

    /// Reads an exact slice of `len` bytes from a byte-aligned reader.
    #[inline]
    fn read_aligned_bytes(&mut self, len: usize) -> Result<&'a [u8], InflateError> {
        let end = self.pos.checked_add(len).ok_or(InflateError::Truncated)?;
        if end > self.data.len() {
            return Err(InflateError::Truncated);
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
}

#[derive(Clone, Copy)]
struct Huffman {
    counts: [u16; MAX_BITS + 1],
    symbols: [u16; MAX_LIT_CODES],
    /// Fast lookup table for codes of length 1..=FAST_BITS.
    /// Entry format: 0 = not in fast table (length > FAST_BITS or invalid);
    /// non-zero = ((length as u16) << 10) | symbol.
    fast: [u16; FAST_SIZE],
}

impl Huffman {
    const EMPTY: Self = Self {
        counts: [0; MAX_BITS + 1],
        symbols: [0; MAX_LIT_CODES],
        fast: [0; FAST_SIZE],
    };

    /// Builds the canonical code counts, symbol order, and fast lookup table (RFC 1951 3.2.2).
    fn build(&mut self, lengths: &[u8]) -> Result<(), InflateError> {
        self.counts = [0; MAX_BITS + 1];
        self.symbols = [0; MAX_LIT_CODES];
        self.fast = [0; FAST_SIZE];
        if lengths.len() > self.symbols.len() {
            return Err(InflateError::InvalidHuffman);
        }
        for &length in lengths {
            if length as usize > MAX_BITS {
                return Err(InflateError::InvalidHuffman);
            }
            self.counts[length as usize] += 1;
        }
        self.counts[0] = 0;
        // Check for over-subscribed code tree (Kraft inequality):
        // At each bit length, the number of available prefixes (left) must not drop below 0.
        let mut left = 1i32;
        for length in 1..=MAX_BITS {
            left <<= 1;
            left -= self.counts[length] as i32;
            if left < 0 {
                return Err(InflateError::InvalidHuffman);
            }
        }
        let mut offsets = [0u16; MAX_BITS + 1];
        for length in 1..=MAX_BITS {
            offsets[length] = offsets[length - 1] + self.counts[length - 1];
        }
        for (symbol, &length) in lengths.iter().enumerate() {
            if length == 0 {
                continue;
            }
            let slot = offsets[length as usize] as usize;
            if slot >= self.symbols.len() {
                return Err(InflateError::InvalidHuffman);
            }
            self.symbols[slot] = symbol as u16;
            offsets[length as usize] += 1;
        }

        // Populate fast lookup table for codes of length 1..=FAST_BITS.
        let mut code = 0u32;
        let mut sym_idx = 0usize;
        for length in 1..=FAST_BITS {
            let count = self.counts[length] as usize;
            let step = 1usize << length;
            for _ in 0..count {
                let symbol = self.symbols[sym_idx];
                sym_idx += 1;
                let rev = ((code as u16).reverse_bits() >> (16 - length)) as usize;
                let entry = ((length as u16) << 10) | symbol;
                let mut idx = rev;
                while idx < FAST_SIZE {
                    self.fast[idx] = entry;
                    idx += step;
                }
                code += 1;
            }
            code <<= 1;
        }
        Ok(())
    }

    /// Decodes one symbol using the fast lookup table with canonical fallback.
    #[inline(always)]
    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, InflateError> {
        if reader.bitcount < MAX_BITS as u32 {
            reader.refill();
        }
        let fast_entry = self.fast[(reader.bitbuf as usize) & FAST_MASK];
        if fast_entry != 0 {
            let len = (fast_entry >> 10) as u32;
            if reader.bitcount < len {
                return Err(InflateError::Truncated);
            }
            reader.bitbuf >>= len;
            reader.bitcount -= len;
            return Ok(fast_entry & 0x03FF);
        }
        self.decode_slow(reader)
    }

    #[cold]
    fn decode_slow(&self, reader: &mut BitReader<'_>) -> Result<u16, InflateError> {
        let mut code = 0u32;
        let mut first = 0u32;
        let mut index = 0u32;
        for length in 1..=MAX_BITS {
            if reader.bitcount == 0 {
                reader.refill();
                if reader.bitcount == 0 {
                    return Err(InflateError::Truncated);
                }
            }
            code |= (reader.bitbuf & 1) as u32;
            reader.bitbuf >>= 1;
            reader.bitcount -= 1;
            let count = self.counts[length] as u32;
            if code >= first && code - first < count {
                let slot = index + (code - first);
                if slot as usize >= self.symbols.len() {
                    return Err(InflateError::InvalidHuffman);
                }
                return Ok(self.symbols[slot as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(InflateError::InvalidHuffman)
    }
}

/// Builds the fixed literal/length tree from RFC 1951 3.2.6.
fn fixed_literal_tree() -> Result<Huffman, InflateError> {
    let mut lengths = [0u8; MAX_LIT_CODES];
    for (symbol, slot) in lengths.iter_mut().enumerate() {
        *slot = match symbol {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    let mut tree = Huffman::EMPTY;
    tree.build(&lengths)?;
    Ok(tree)
}

/// Builds the fixed distance tree: 32 five-bit codes.
fn fixed_distance_tree() -> Result<Huffman, InflateError> {
    let mut tree = Huffman::EMPTY;
    tree.build(&[5u8; MAX_DIST_CODES])?;
    Ok(tree)
}

trait InflateOutput {
    fn written(&self) -> usize;
    fn push_byte(&mut self, byte: u8) -> Result<(), InflateError>;
    fn copy_literal_slice(&mut self, src: &[u8]) -> Result<(), InflateError>;
    fn copy_match(&mut self, distance: usize, length: usize) -> Result<(), InflateError>;
}

struct SliceOut<'a> {
    out: &'a mut [u8],
    written: usize,
}

impl<'a> InflateOutput for SliceOut<'a> {
    #[inline(always)]
    fn written(&self) -> usize {
        self.written
    }

    #[inline(always)]
    fn push_byte(&mut self, byte: u8) -> Result<(), InflateError> {
        if self.written >= self.out.len() {
            return Err(InflateError::OutputLimit);
        }
        self.out[self.written] = byte;
        self.written += 1;
        Ok(())
    }

    #[inline]
    fn copy_literal_slice(&mut self, src: &[u8]) -> Result<(), InflateError> {
        let avail = self.out.len() - self.written;
        if src.len() > avail {
            self.out[self.written..].copy_from_slice(&src[..avail]);
            self.written = self.out.len();
            return Err(InflateError::OutputLimit);
        }
        self.out[self.written..self.written + src.len()].copy_from_slice(src);
        self.written += src.len();
        Ok(())
    }

    #[inline(always)]
    fn copy_match(&mut self, distance: usize, length: usize) -> Result<(), InflateError> {
        if distance == 0 || distance > self.written {
            return Err(InflateError::InvalidDistance);
        }
        if self.written + length > self.out.len() {
            let mut source = self.written - distance;
            while self.written < self.out.len() {
                self.out[self.written] = self.out[source];
                self.written += 1;
                source += 1;
            }
            return Err(InflateError::OutputLimit);
        }
        let start = self.written;
        let src = start - distance;
        if distance >= length {
            self.out.copy_within(src..src + length, start);
        } else if distance == 1 {
            let b = self.out[src];
            self.out[start..start + length].fill(b);
        } else {
            let mut dst = start;
            let mut s = src;
            for _ in 0..length {
                self.out[dst] = self.out[s];
                dst += 1;
                s += 1;
            }
        }
        self.written = start + length;
        Ok(())
    }
}

struct VecOut<F: FnMut(usize)> {
    buf: Vec<u8>,
    limit: usize,
    on_alloc: F,
}

impl<F: FnMut(usize)> VecOut<F> {
    fn new(initial_cap: usize, limit: usize, mut on_alloc: F) -> Self {
        let cap = core::cmp::min(initial_cap, limit);
        let buf = Vec::with_capacity(cap);
        on_alloc(buf.capacity());
        Self {
            buf,
            limit,
            on_alloc,
        }
    }

    #[inline(always)]
    fn ensure_additional(&mut self, additional: usize) -> Result<(), InflateError> {
        let needed = self
            .buf
            .len()
            .checked_add(additional)
            .ok_or(InflateError::OutputLimit)?;
        if needed > self.limit {
            return Err(InflateError::OutputLimit);
        }
        if needed > self.buf.capacity() {
            let mut new_cap = core::cmp::max(4096, self.buf.capacity().saturating_mul(2));
            while new_cap < needed {
                new_cap = new_cap.saturating_mul(2);
            }
            new_cap = core::cmp::min(self.limit, new_cap);
            self.buf.reserve_exact(new_cap - self.buf.len());
            (self.on_alloc)(self.buf.capacity());
        }
        Ok(())
    }
}

impl<F: FnMut(usize)> InflateOutput for VecOut<F> {
    #[inline(always)]
    fn written(&self) -> usize {
        self.buf.len()
    }

    #[inline(always)]
    fn push_byte(&mut self, byte: u8) -> Result<(), InflateError> {
        if self.buf.len() == self.buf.capacity() {
            self.ensure_additional(1)?;
        } else if self.buf.len() >= self.limit {
            return Err(InflateError::OutputLimit);
        }
        self.buf.push(byte);
        Ok(())
    }

    #[inline]
    fn copy_literal_slice(&mut self, src: &[u8]) -> Result<(), InflateError> {
        self.ensure_additional(src.len())?;
        self.buf.extend_from_slice(src);
        Ok(())
    }

    #[inline(always)]
    fn copy_match(&mut self, distance: usize, length: usize) -> Result<(), InflateError> {
        let start = self.buf.len();
        if distance == 0 || distance > start {
            return Err(InflateError::InvalidDistance);
        }
        self.ensure_additional(length)?;
        let src = start - distance;
        if distance >= length {
            self.buf.extend_from_within(src..src + length);
        } else if distance == 1 {
            let b = self.buf[src];
            self.buf.resize(start + length, b);
        } else {
            let mut remaining = length;
            let mut cur_dist = distance;
            while remaining > 0 {
                let chunk = core::cmp::min(remaining, cur_dist);
                let cur_src = self.buf.len() - cur_dist;
                self.buf.extend_from_within(cur_src..cur_src + chunk);
                remaining -= chunk;
                cur_dist += chunk;
            }
        }
        Ok(())
    }
}

fn inflate_compressed<O: InflateOutput>(
    reader: &mut BitReader<'_>,
    out: &mut O,
) -> Result<usize, InflateError> {
    let mut final_block = false;
    while !final_block {
        final_block = reader.bits(1)? != 0;
        let block_type = reader.bits(2)?;
        match block_type {
            0 => {
                reader.align();
                let header = reader.read_aligned_bytes(4)?;
                let len = u16::from_le_bytes([header[0], header[1]]) as usize;
                let nlen = u16::from_le_bytes([header[2], header[3]]) as usize;
                if len != (!nlen & 0xFFFF) {
                    return Err(InflateError::InvalidStoredLength);
                }
                let payload = reader.read_aligned_bytes(len)?;
                out.copy_literal_slice(payload)?;
            }
            1 | 2 => {
                let literal_tree;
                let distance_tree;
                if block_type == 1 {
                    literal_tree = fixed_literal_tree()?;
                    distance_tree = fixed_distance_tree()?;
                } else {
                    let (literal, distance) = dynamic_trees(reader)?;
                    literal_tree = literal;
                    distance_tree = distance;
                }
                loop {
                    let symbol = literal_tree.decode(reader)? as usize;
                    match symbol {
                        0..=255 => {
                            out.push_byte(symbol as u8)?;
                        }
                        256 => break,
                        257..=285 => {
                            let slot = symbol - 257;
                            let length = LENGTH_BASE[slot] as usize
                                + reader.bits(LENGTH_EXTRA[slot])? as usize;
                            let distance_symbol = distance_tree.decode(reader)? as usize;
                            if distance_symbol > 29 {
                                return Err(InflateError::InvalidDistance);
                            }
                            let distance = DIST_BASE[distance_symbol] as usize
                                + reader.bits(DIST_EXTRA[distance_symbol])? as usize;
                            out.copy_match(distance, length)?;
                        }
                        _ => return Err(InflateError::InvalidSymbol),
                    }
                }
            }
            _ => return Err(InflateError::InvalidBlockType),
        }
    }
    Ok(out.written())
}

/// Reads a dynamic block's two Huffman trees.
fn dynamic_trees(reader: &mut BitReader<'_>) -> Result<(Huffman, Huffman), InflateError> {
    let literal_count = reader.bits(5)? as usize + 257;
    let distance_count = reader.bits(5)? as usize + 1;
    let code_length_count = reader.bits(4)? as usize + 4;
    if literal_count > 286 || distance_count > MAX_DIST_CODES || code_length_count > 19 {
        return Err(InflateError::InvalidHuffman);
    }

    let mut code_lengths = [0u8; 19];
    for &position in CODE_LENGTH_ORDER.iter().take(code_length_count) {
        code_lengths[position] = reader.bits(3)? as u8;
    }
    let mut code_tree = Huffman::EMPTY;
    code_tree.build(&code_lengths)?;

    let mut lengths = [0u8; MAX_LIT_CODES + MAX_DIST_CODES];
    let total = literal_count + distance_count;
    if total > lengths.len() {
        return Err(InflateError::InvalidHuffman);
    }
    let mut index = 0usize;
    while index < total {
        let symbol = code_tree.decode(reader)?;
        match symbol {
            0..=15 => {
                lengths[index] = symbol as u8;
                index += 1;
            }
            16 => {
                if index == 0 {
                    return Err(InflateError::InvalidHuffman);
                }
                let repeat = 3 + reader.bits(2)? as usize;
                let previous = lengths[index - 1];
                if index + repeat > total {
                    return Err(InflateError::InvalidHuffman);
                }
                for _ in 0..repeat {
                    lengths[index] = previous;
                    index += 1;
                }
            }
            17 => {
                let repeat = 3 + reader.bits(3)? as usize;
                if index + repeat > total {
                    return Err(InflateError::InvalidHuffman);
                }
                index += repeat;
            }
            18 => {
                let repeat = 11 + reader.bits(7)? as usize;
                if index + repeat > total {
                    return Err(InflateError::InvalidHuffman);
                }
                index += repeat;
            }
            _ => return Err(InflateError::InvalidHuffman),
        }
    }

    if lengths[256] == 0 {
        return Err(InflateError::InvalidHuffman);
    }

    let mut literal_tree = Huffman::EMPTY;
    literal_tree.build(&lengths[..literal_count])?;
    let mut distance_tree = Huffman::EMPTY;
    distance_tree.build(&lengths[literal_count..total])?;
    Ok((literal_tree, distance_tree))
}

/// Decodes a raw DEFLATE stream into caller-provided slice.
pub fn inflate_raw(input: &[u8], out: &mut [u8]) -> Result<usize, InflateError> {
    let mut reader = BitReader::new(input);
    let mut sink = SliceOut { out, written: 0 };
    inflate_compressed(&mut reader, &mut sink)
}

/// Decodes a raw DEFLATE stream into a single-pass geometrically growing `Vec<u8>`
/// bounded by `limit`, reporting each buffer capacity to `on_alloc`.
pub fn inflate_raw_vec_bounded<F: FnMut(usize)>(
    input: &[u8],
    initial_cap: usize,
    limit: usize,
    on_alloc: F,
) -> Result<Vec<u8>, InflateError> {
    let mut reader = BitReader::new(input);
    let mut sink = VecOut::new(initial_cap, limit, on_alloc);
    inflate_compressed(&mut reader, &mut sink)?;
    Ok(sink.buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huffman_rejects_oversubscribed_tree() {
        let mut tree = Huffman::EMPTY;
        // 3 symbols of length 1: maximum possible symbols of length 1 in binary tree is 2.
        // This is over-subscribed and must be rejected by Kraft inequality check.
        let oversubscribed = [1u8, 1u8, 1u8];
        assert_eq!(tree.build(&oversubscribed), Err(InflateError::InvalidHuffman));
    }

    #[test]
    fn huffman_accepts_valid_tree() {
        let mut tree = Huffman::EMPTY;
        // 2 symbols of length 1 (full tree):
        let valid = [1u8, 1u8];
        assert!(tree.build(&valid).is_ok());
    }

    #[test]
    fn inflate_raw_and_vec_match_on_stored_and_fixed_blocks() {
        // Stored block: BFINAL=1, BTYPE=00, LEN=5, NLEN=!5, "hello"
        let stored = [0x01u8, 0x05, 0x00, 0xFA, 0xFF, b'h', b'e', b'l', b'l', b'o'];
        let mut slice_out = [0u8; 16];
        let n = inflate_raw(&stored, &mut slice_out).expect("stored inflate_raw");
        assert_eq!(&slice_out[..n], b"hello");

        let vec_out = inflate_raw_vec_bounded(&stored, 4, 64, |_| {}).expect("stored inflate_raw_vec");
        assert_eq!(vec_out, b"hello");

        // Fixed Huffman stream with overlapping match (distance=1 RLE: 'A' repeated 10 times):
        // 'A' (65 -> 8-bit fixed code 65+48=113=0b01110001), len=9 (sym 263 -> 7-bit 0b0000111),
        // dist=1 (sym 0 -> 5-bit 0b00000), EOB (sym 256 -> 7-bit 0b0000000).
        let mut bits: u64 = 0;
        let mut nbits: u32 = 0;
        let push_lsb = |val: u32, count: u32, bits: &mut u64, nbits: &mut u32| {
            *bits |= (val as u64) << *nbits;
            *nbits += count;
        };
        let push_huff = |code: u32, count: u32, bits: &mut u64, nbits: &mut u32| {
            let rev = (code as u16).reverse_bits() >> (16 - count);
            push_lsb(rev as u32, count, bits, nbits);
        };
        push_lsb(1, 1, &mut bits, &mut nbits); // BFINAL=1
        push_lsb(1, 2, &mut bits, &mut nbits); // BTYPE=01 (fixed)
        push_huff(65 + 48, 8, &mut bits, &mut nbits); // 'A'
        push_huff(7, 7, &mut bits, &mut nbits); // sym 263 -> length 9
        push_huff(0, 5, &mut bits, &mut nbits); // dist sym 0 -> distance 1
        push_huff(0, 7, &mut bits, &mut nbits); // EOB (sym 256)
        let byte_len = ((nbits + 7) / 8) as usize;
        let stream = bits.to_le_bytes();
        let compressed = &stream[..byte_len];

        let mut out_buf = [0u8; 32];
        let n2 = inflate_raw(compressed, &mut out_buf).expect("fixed RLE inflate_raw");
        assert_eq!(&out_buf[..n2], b"AAAAAAAAAA");

        let vec_out2 = inflate_raw_vec_bounded(compressed, 4, 64, |_| {}).expect("fixed RLE vec");
        assert_eq!(vec_out2, b"AAAAAAAAAA");

        // OutputLimit enforced strictly on both paths.
        let mut tiny = [0u8; 5];
        assert_eq!(inflate_raw(compressed, &mut tiny), Err(InflateError::OutputLimit));
        assert_eq!(
            inflate_raw_vec_bounded(compressed, 4, 5, |_| {}),
            Err(InflateError::OutputLimit)
        );
    }
}
