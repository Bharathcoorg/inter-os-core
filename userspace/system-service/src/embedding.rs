// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Lexical n-gram feature projection baseline for InterOS on-device text search
//! and semantic indexing (`aid`).
//!
//! Strictly `#![no_std]` and zero heap allocation in all execution loops.
//! Computes L2-normalized 768-dimensional float and fixed-point (Q7) lexical embedding
//! vectors compatible with Matryoshka representation dimensions (128, 256, 512, 768)
//! and `interos_std::ai::cosine_similarity_q7`.
//!
//! Note: This is a fast, deterministic lexical feature hashing algorithm and baseline,
//! not physical neural EmbeddingGemma 2 model weights.

#[cfg(test)]
use interos_std as std;

/// The width this projection produces, chosen to match the hidden width the
/// published `embeddinggemma-300M-Q8_0.gguf` declares (768) so a caller holding
/// either vector sizes one buffer. It is not that model's output: nothing in this
/// module reads a weight file.
pub const EMBEDDING_DIM: usize = 768;

/// The sub-dimensions the platform's callers are asked for by convention
/// (128, 256, 512, 768). `compute_embedding_768` fills any width from 1 to
/// `EMBEDDING_DIM`, so this list names what is normally requested, not what is
/// accepted.
pub const MATRYOSHKA_DIMS: [usize; 4] = [128, 256, 512, 768];

/// Computes software single-precision floating-point square root via Newton-Raphson.
///
/// Fully `#![no_std]` compliant without linking `libm` or external math runtimes.
pub fn f32_sqrt(val: f32) -> f32 {
    if val <= 0.0 {
        return 0.0;
    }
    // Bit-level initial reciprocal square root guess (fast inverse sqrt style)
    let i = val.to_bits();
    let i = (i >> 1) + 0x1fbb4000;
    let mut x = f32::from_bits(i);

    // 4 iterations of Newton-Raphson refinement: x_{n+1} = 0.5 * (x_n + val / x_n)
    x = 0.5 * (x + val / x);
    x = 0.5 * (x + val / x);
    x = 0.5 * (x + val / x);
    x = 0.5 * (x + val / x);
    x
}

/// 64-bit FNV-1a hash with SplitMix64 avalanche permutation.
#[inline]
fn hash_bytes_with_seed(bytes: &[u8], seed: u64) -> u64 {
    let mut h = seed;
    for &b in bytes {
        let c = b.to_ascii_lowercase();
        h ^= c as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    // SplitMix64 finalizer
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58476d1ce4e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d049bb133111eb);
    h ^= h >> 31;
    h
}

/// Prime seed constants for multi-hash feature projection.
const PROJECTION_SEEDS: [u64; 12] = [
    0x517cc1b727220a95,
    0x6c62272e07bb0142,
    0x9e3779b97f4a7c15,
    0x243f6a8885a308d3,
    0x13198a2e03707344,
    0xa4093822299f31d0,
    0x712feb58476d1ce4,
    0x3c6ef372fe94f82b,
    0xbb67ae8584caa73b,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

/// Checks whether a byte is an ASCII token boundary (whitespace or punctuation).
#[inline]
fn is_token_boundary(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'\n' | b'\r' | b'.' | b',' | b';' | b':' | b'!' | b'?' | b'/' | b'\\'
            | b'-' | b'_' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'"' | b'\''
    )
}

/// Computes an L2-normalized float embedding vector for arbitrary target dimensions.
///
/// Truncates to `target_dim` (e.g. 128, 256, 512, 768) and L2-normalizes the vector.
pub fn compute_text_embedding_dim_f32(text: &[u8], out: &mut [f32], target_dim: usize) {
    let dim = target_dim.min(out.len()).min(EMBEDDING_DIM);
    if dim == 0 {
        return;
    }

    // Zero out the target slice
    for v in out[..dim].iter_mut() {
        *v = 0.0;
    }

    if text.is_empty() {
        return;
    }

    let mut token_start = 0usize;
    let mut in_token = false;
    let mut token_index = 0usize;

    let len = text.len();
    for i in 0..=len {
        let is_end = i == len || is_token_boundary(text[i]);
        if is_end {
            if in_token {
                let token = &text[token_start..i];
                project_token(token, token_index, out, dim);
                token_index = token_index.saturating_add(1);
                in_token = false;
            }
        } else if !in_token {
            token_start = i;
            in_token = true;
        }
    }

    // L2-normalize the output vector
    let mut sum_sq = 0.0f32;
    for &v in out[..dim].iter() {
        sum_sq += v * v;
    }

    let norm = f32_sqrt(sum_sq);
    if norm > 1e-12 {
        let inv_norm = 1.0 / norm;
        for v in out[..dim].iter_mut() {
            *v *= inv_norm;
        }
    }
}

/// Projects a single token into the embedding vector using multi-hash feature mapping
/// and subword character n-grams.
#[inline]
fn project_token(token: &[u8], token_idx: usize, out: &mut [f32], dim: usize) {
    if token.is_empty() || dim == 0 {
        return;
    }

    // Position-dependent soft weighting: earlier words have slightly higher salience
    let pos_weight = 1.0f32 / (1.0f32 + 0.03f32 * (token_idx as f32));

    // 1. Whole-word multi-hash projection
    for &seed in &PROJECTION_SEEDS {
        let h = hash_bytes_with_seed(token, seed);
        let idx = (h as usize) % dim;
        let sign = if (h >> 32) & 1 == 0 { 1.0f32 } else { -1.0f32 };
        out[idx] += sign * pos_weight;
    }

    // 2. Character subword n-gram feature projection for morphological resilience
    if token.len() >= 2 {
        for j in 0..=token.len() - 2 {
            let bigram = &token[j..j + 2];
            let h = hash_bytes_with_seed(bigram, 0x3c6ef372fe94f82b);
            let idx = (h as usize) % dim;
            let sign = if (h >> 32) & 1 == 0 { 0.35f32 } else { -0.35f32 };
            out[idx] += sign * pos_weight;
        }
    }
    if token.len() >= 3 {
        for j in 0..=token.len() - 3 {
            let trigram = &token[j..j + 3];
            let h = hash_bytes_with_seed(trigram, 0x9e3779b97f4a7c15);
            let idx = (h as usize) % dim;
            let sign = if (h >> 32) & 1 == 0 { 0.5f32 } else { -0.5f32 };
            out[idx] += sign * pos_weight;
        }
    }
}

/// Quantizes an L2-normalized float embedding slice into Q7 fixed-point representation (`[-127, 127]`).
pub fn quantize_f32_to_q7(f32_vec: &[f32], q7_out: &mut [i8]) {
    let len = f32_vec.len().min(q7_out.len());
    for i in 0..len {
        let scaled = f32_vec[i] * 127.0f32;
        let rounded = if scaled >= 0.0 {
            scaled + 0.5f32
        } else {
            scaled - 0.5f32
        };
        let clamped = if rounded > 127.0 {
            127.0
        } else if rounded < -127.0 {
            -127.0
        } else {
            rounded
        };
        q7_out[i] = clamped as i8;
    }
}

/// Computes a normalized 768-dimensional L2-normalized float embedding from an input text query.
///
/// Guaranteed zero heap allocations and `#![no_std]`.
pub fn compute_text_embedding_f32(text: &[u8], out: &mut [f32; EMBEDDING_DIM]) {
    compute_text_embedding_dim_f32(text, out, EMBEDDING_DIM);
}

/// Computes a normalized 768-dimensional L2-normalized Q7 fixed-point embedding from an input text query.
///
/// Output matches `interos_std::ai::cosine_similarity_q7` conventions.
/// Guaranteed zero heap allocations and `#![no_std]`.
pub fn compute_text_embedding_q7(text: &[u8], out: &mut [i8; EMBEDDING_DIM]) {
    let mut temp = [0.0f32; EMBEDDING_DIM];
    compute_text_embedding_f32(text, &mut temp);
    quantize_f32_to_q7(&temp, out);
}

/// Universal embedding generator supporting selectable dimensions (128, 256, 512, 768)
/// and writing to optional float and/or Q7 fixed-point buffers.
pub fn compute_embedding_768(
    text: &[u8],
    target_dim: usize,
    out_f32: Option<&mut [f32]>,
    out_q7: Option<&mut [i8]>,
) {
    let dim = target_dim.clamp(1, EMBEDDING_DIM);
    let mut temp = [0.0f32; EMBEDDING_DIM];
    compute_text_embedding_dim_f32(text, &mut temp, dim);

    if let Some(f) = out_f32 {
        let copy_len = dim.min(f.len());
        f[..copy_len].copy_from_slice(&temp[..copy_len]);
    }
    if let Some(q) = out_q7 {
        let copy_len = dim.min(q.len());
        quantize_f32_to_q7(&temp[..copy_len], &mut q[..copy_len]);
    }
}

/// The FNV-1a 64-bit offset basis, the seed every embedding digest starts from.
///
/// WHY the same function on both sides of a comparison: a digest is only a proof
/// when both sides compute it the same way, so this is a named constant rather
/// than a literal spelled out at each call site.
pub const EMBEDDING_DIGEST_BASIS: u64 = 0xcbf29ce484222325;

/// The FNV-1a 64-bit prime.
pub const EMBEDDING_DIGEST_PRIME: u64 = 0x100000001b3;

/// The tag every embedding digest starts from.
///
/// WHY a tag: a digest over a byte sequence is only comparable with another
/// digest over the same kind of sequence. The tag says which kind this is, so a
/// digest of a weight row cannot be mistaken for a digest of a vector.
pub const EMBEDDING_DIGEST_TAG: &[u8] = b"interos-embedding-vector-v1";

/// Folds `bytes` into an FNV-1a 64-bit hash.
#[inline]
fn absorb(hash: &mut u64, bytes: &[u8]) {
    for &byte in bytes {
        *hash ^= byte as u64;
        *hash = hash.wrapping_mul(EMBEDDING_DIGEST_PRIME);
    }
}

/// A digest over every component of an embedding vector.
///
/// WHAT IT COVERS: the width the run answered in, the number of components it
/// produced, and the IEEE-754 bit pattern of every component. The bits, not the
/// decimals: a printed decimal is a rounding of the number the engine held, and
/// two runs of the same arithmetic either hold the same bits or they do not.
///
/// WHY A DIGEST AND NOT THE VECTOR: a vector of this width is thousands of
/// numbers, and a device prints over a serial console. A digest is one number
/// that stands for the whole vector, so a device run and a host run of the same
/// file over the same ids can be compared without either side printing the
/// vector.
///
/// WHY THE WIDTH AND THE COUNT ARE SEPARATE FROM THE COMPONENTS: a digest over
/// the components alone would answer the same for a 768-wide vector and a
/// 512-wide one that happen to share a prefix, and the width is the number the
/// caller allocates.
pub fn vector_digest(width: usize, components: &[f32]) -> u64 {
    let mut hash = EMBEDDING_DIGEST_BASIS;
    absorb(&mut hash, EMBEDDING_DIGEST_TAG);
    absorb(&mut hash, &(width as u64).to_le_bytes());
    absorb(&mut hash, &(components.len() as u64).to_le_bytes());
    for &component in components {
        absorb(&mut hash, &component.to_bits().to_le_bytes());
    }
    hash
}

/// The largest absolute difference between two vectors, over the components both
/// hold.
///
/// WHY THIS IS A NUMBER AND NOT A COMPARISON: a mismatch has to be diagnosable.
/// Two digests that differ say that the vectors differ and nothing else; the
/// largest difference says how far apart they are, which is the difference
/// between a rounding and a wrong tensor.
pub fn max_abs_difference(a: &[f32], b: &[f32]) -> f64 {
    let shared = a.len().min(b.len());
    let mut worst = 0.0f64;
    for index in 0..shared {
        let left = a[index] as f64;
        let right = b[index] as f64;
        let difference = if left < right { right - left } else { left - right };
        if difference > worst {
            worst = difference;
        }
    }
    worst
}

/// The cosine of the angle between two vectors, over every component both hold.
///
/// WHY IT IS COMPUTED HERE AND NOT READ FROM A LIBRARY: this crate is
/// `#![no_std]`, and a cosine needs a square root that the core does not
/// provide. The Newton iteration below is the same one `f32_sqrt` uses, over
/// `f64` so that the sum over hundreds of components does not lose the low bits
/// that decide whether two runs agree.
///
/// WHAT A ZERO VECTOR ANSWERS: zero. There is no angle between a vector and
/// nothing, and a number that reads like an angle would be one.
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f64 {
    let shared = a.len().min(b.len());
    let mut dot = 0.0f64;
    let mut norm_a = 0.0f64;
    let mut norm_b = 0.0f64;
    for index in 0..shared {
        let left = a[index] as f64;
        let right = b[index] as f64;
        dot += left * right;
        norm_a += left * left;
        norm_b += right * right;
    }
    let denominator = f64_sqrt(norm_a) * f64_sqrt(norm_b);
    if denominator <= 0.0 {
        return 0.0;
    }
    dot / denominator
}

/// The square root of a non-negative `f64`, by Newton iteration.
///
/// WHY it starts at the value itself: Newton's method for a square root
/// converges from any positive start, and a run of iterations from above reaches
/// the root long before the loop ends. The value is positive here by the
/// caller's own arithmetic -- a sum of squares -- so the seed is positive too.
fn f64_sqrt(value: f64) -> f64 {
    if !(value > 0.0) {
        return 0.0;
    }
    let mut guess = value;
    for _ in 0..64 {
        guess = 0.5 * (guess + value / guess);
    }
    guess
}

/// Writes a digest as sixteen lowercase hex digits.
///
/// WHY hex and not a decimal: the digest is a bit pattern, and a reader
/// comparing two runs compares the characters, not the numbers.
pub fn format_digest_hex(digest: u64, out: &mut [u8; 16]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for index in (0..16).rev() {
        out[index] = DIGITS[((digest >> ((15 - index) * 4)) & 0xf) as usize];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_f32_sqrt_accuracy() {
        assert_eq!(f32_sqrt(0.0), 0.0);
        assert!((f32_sqrt(1.0) - 1.0).abs() < 1e-6);
        assert!((f32_sqrt(4.0) - 2.0).abs() < 1e-6);
        assert!((f32_sqrt(9.0) - 3.0).abs() < 1e-6);
        assert!((f32_sqrt(16.0) - 4.0).abs() < 1e-6);
        assert!((f32_sqrt(0.25) - 0.5).abs() < 1e-6);
    }

    #[test]
    fn test_compute_embedding_f32_dimension_and_l2_normalization() {
        let mut emb = [0.0f32; EMBEDDING_DIM];
        compute_text_embedding_f32(b"What is the system storage status?", &mut emb);

        // Check dimension
        assert_eq!(emb.len(), 768);

        // Check L2 norm is 1.0 (within single-precision tolerance)
        let mut sum_sq = 0.0f32;
        for &v in emb.iter() {
            sum_sq += v * v;
        }
        let norm = f32_sqrt(sum_sq);
        assert!(
            (norm - 1.0).abs() < 1e-4,
            "norm should be 1.0, got {}",
            norm
        );
    }

    #[test]
    fn test_compute_embedding_q7_bounds() {
        let mut q7 = [0i8; EMBEDDING_DIM];
        compute_text_embedding_q7(b"Open camera app with autofocus", &mut q7);

        assert_eq!(q7.len(), 768);
        let mut non_zero_count = 0;
        for &val in q7.iter() {
            assert!(val >= -127);
            if val != 0 {
                non_zero_count += 1;
            }
        }
        assert!(non_zero_count > 30, "embedding must have rich representation, got {}", non_zero_count);
    }

    #[test]
    fn test_cosine_similarity_identical_queries() {
        let mut v1 = [0i8; EMBEDDING_DIM];
        let mut v2 = [0i8; EMBEDDING_DIM];

        compute_text_embedding_q7(b"wireless network connection", &mut v1);
        compute_text_embedding_q7(b"wireless network connection", &mut v2);

        let sim = std::ai::cosine_similarity_q7(&v1, &v2);
        // Identical vectors should have similarity near maximum Q15 (32767)
        assert!(sim > 32000, "expected near 32767, got {}", sim);
    }

    #[test]
    fn test_cosine_similarity_similar_vs_dissimilar_queries() {
        let mut v_base = [0i8; EMBEDDING_DIM];
        let mut v_sim = [0i8; EMBEDDING_DIM];
        let mut v_diff = [0i8; EMBEDDING_DIM];

        compute_text_embedding_q7(b"network wifi connection settings", &mut v_base);
        compute_text_embedding_q7(b"wifi network settings configuration", &mut v_sim);
        compute_text_embedding_q7(b"fresh organic banana smoothie recipe", &mut v_diff);

        let sim_close = std::ai::cosine_similarity_q7(&v_base, &v_sim);
        let sim_far = std::ai::cosine_similarity_q7(&v_base, &v_diff);

        assert!(
            sim_close > sim_far,
            "similar query similarity ({}) must exceed dissimilar query similarity ({})",
            sim_close,
            sim_far
        );
        assert!(sim_close > 10000, "close similarity should be distinctly positive");
    }

    #[test]
    fn test_matryoshka_subdimension_truncation() {
        for &dim in &MATRYOSHKA_DIMS {
            let mut emb = [0.0f32; EMBEDDING_DIM];
            compute_text_embedding_dim_f32(b"battery power management", &mut emb, dim);

            let mut sum_sq = 0.0f32;
            for &v in emb[..dim].iter() {
                sum_sq += v * v;
            }
            let norm = f32_sqrt(sum_sq);
            assert!(
                (norm - 1.0).abs() < 1e-4,
                "dimension {} must be L2 normalized, got norm {}",
                dim,
                norm
            );

            // Everything beyond dim should remain 0
            for &v in emb[dim..].iter() {
                assert_eq!(v, 0.0);
            }
        }
    }

    /// The digest has to be a digest: the same vector gives the same number, and
    /// any change to any component changes it.
    #[test]
    fn test_the_vector_digest_covers_the_width_the_count_and_every_component() {
        let vector = [0.25f32, -0.5, 0.75, 1.0];
        let digest = vector_digest(4, &vector);
        assert_eq!(digest, vector_digest(4, &vector), "the digest is not deterministic");

        // One bit different in one component: a different vector, a different digest.
        let mut changed = vector;
        changed[2] = f32::from_bits(0.75f32.to_bits() + 1);
        assert_ne!(
            digest,
            vector_digest(4, &changed),
            "a vector that differs in one bit produced the same digest"
        );

        // A different width over the same components is a different answer.
        assert_ne!(
            digest,
            vector_digest(5, &vector),
            "the width is not part of the digest"
        );

        // A different count over the same width is a different answer too.
        assert_ne!(
            digest,
            vector_digest(4, &vector[..3]),
            "the component count is not part of the digest"
        );
    }

    /// The digest is over the bits the engine held, so a value that is not a
    /// number cannot hide inside it.
    #[test]
    fn test_the_vector_digest_separates_the_values_a_float_cannot_print() {
        let quiet = [f32::from_bits(0x7fc0_0000)];
        let loud = [f32::from_bits(0x7fc0_0001)];
        assert_ne!(
            vector_digest(1, &quiet),
            vector_digest(1, &loud),
            "two different bit patterns produced the same digest"
        );
    }

    /// The metrics have to measure the whole vector, not its first few numbers.
    #[test]
    fn test_the_vector_metrics_measure_every_component() {
        let left = [1.0f32, 0.0, 0.0, 0.0];
        let right = [1.0f32, 0.0, 0.0, 0.5];
        assert!(
            (max_abs_difference(&left, &right) - 0.5).abs() < 1e-9,
            "the largest difference was not found"
        );
        assert!(
            (cosine_similarity(&left, &left) - 1.0).abs() < 1e-9,
            "a vector against itself is not at cosine one"
        );
        // The cosine does not depend on the length of either vector.
        let scaled = [2.0f32, 0.0, 0.0, 0.0];
        assert!(
            (cosine_similarity(&left, &scaled) - 1.0).abs() < 1e-9,
            "a scaled copy of a vector is not at cosine one"
        );
        let orthogonal = [0.0f32, 1.0, 0.0, 0.0];
        assert!(
            cosine_similarity(&left, &orthogonal).abs() < 1e-9,
            "two orthogonal vectors are not at cosine zero"
        );
        assert_eq!(
            cosine_similarity(&[0.0, 0.0], &[0.0, 0.0]),
            0.0,
            "a vector against nothing has no angle"
        );
    }

    /// The digest's own text: sixteen hex digits, and the same number in and out.
    #[test]
    fn test_the_digest_is_written_as_sixteen_hex_digits() {
        let mut text = [0u8; 16];
        format_digest_hex(0x0123_4567_89ab_cdef, &mut text);
        assert_eq!(
            core::str::from_utf8(&text).unwrap(),
            "0123456789abcdef",
            "the digest was not written as sixteen hex digits"
        );
        format_digest_hex(0, &mut text);
        assert_eq!(
            core::str::from_utf8(&text).unwrap(),
            "0000000000000000",
            "a zero digest was not written as sixteen zero digits"
        );
    }
}
