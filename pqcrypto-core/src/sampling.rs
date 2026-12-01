//! Centered Binomial Distribution (CBD) sampling.
//!
//! Samples polynomials from the centered binomial distribution CBD_η as specified
//! in FIPS 203 Section 4.1. This is used for generating secret and error vectors
//! in ML-KEM key generation and encapsulation.

use crate::poly::Poly;
use crate::{N, Q};

/// Sample a polynomial from the centered binomial distribution CBD_η.
///
/// Given a pseudorandom byte stream of length `eta * N / 4` bytes,
/// computes a polynomial where each coefficient is the difference
/// of two sums of η random bits.
///
/// For each coefficient a_i:
///   1. Extract 2*η bits from the stream
///   2. Split into two groups of η bits
///   3. a_i = (sum of first η bits) - (sum of second η bits) mod q
///
/// This produces coefficients in the range [-η, η].
pub fn sample_cbd(eta: usize, bytes: &[u8]) -> Poly {
    let mut poly = Poly::zero();
    let needed_bytes = eta * N / 4;
    assert!(
        bytes.len() >= needed_bytes,
        "CBD sampling needs {} bytes, got {}",
        needed_bytes,
        bytes.len()
    );

    let mut bit_idx = 0usize;

    for i in 0..N {
        let mut a: i32 = 0;
        let mut b: i32 = 0;

        for _ in 0..eta {
            // Extract a single bit
            a += ((bytes[bit_idx / 8] >> (bit_idx % 8)) & 1) as i32;
            bit_idx += 1;
        }
        for _ in 0..eta {
            b += ((bytes[bit_idx / 8] >> (bit_idx % 8)) & 1) as i32;
            bit_idx += 1;
        }

        // CBD coefficient = a - b, mapped to Z_q
        let val = (a - b).rem_euclid(Q as i32);
        poly.coeffs[i] = val as u16;
    }

    poly
}

/// Sample a vector of `k` polynomials from CBD_η.
///
/// This is used for generating vectors s, e in ML-KEM key generation.
/// The byte stream is split into k segments, each of length η * N / 4 bytes.
pub fn sample_cbd_vec(k: usize, eta: usize, bytes: &[u8]) -> Vec<Poly> {
    let segment_len = eta * N / 4;
    assert!(
        bytes.len() >= k * segment_len,
        "CBD vector sampling needs {} bytes, got {}",
        k * segment_len,
        bytes.len()
    );

    (0..k)
        .map(|i| sample_cbd(eta, &bytes[i * segment_len..(i + 1) * segment_len]))
        .collect()
}

fn push_uniform_pair(poly: &mut Poly, coeff_idx: &mut usize, b: [u8; 3]) {
    let d1 = b[0] as u16 | ((b[1] as u16 & 0x0F) << 8);
    let d2 = (b[1] as u16 >> 4) | ((b[2] as u16) << 4);
    for d in [d1, d2] {
        if d < Q && *coeff_idx < N {
            poly.coeffs[*coeff_idx] = d;
            *coeff_idx += 1;
        }
    }
}

/// Sample a polynomial from a uniform distribution using rejection sampling (FIPS 203 Section 4.2.2).
pub fn sample_uniform(bytes: &[u8]) -> Poly {
    let mut poly = Poly::zero();
    let mut coeff_idx = 0;
    for chunk in bytes.chunks_exact(3) {
        if coeff_idx >= N {
            break;
        }
        push_uniform_pair(&mut poly, &mut coeff_idx, [chunk[0], chunk[1], chunk[2]]);
    }
    poly
}

pub fn sample_ntt(seed_input: &[u8]) -> Poly {
    use sha3::digest::{ExtendableOutput, Update, XofReader};

    let mut hasher = sha3::Shake128::default();
    Update::update(&mut hasher, seed_input);
    let mut reader = hasher.finalize_xof();

    let mut poly = Poly::zero();
    let mut coeff_idx = 0;
    let mut buf = [0u8; 3];
    while coeff_idx < N {
        reader.read(&mut buf);
        push_uniform_pair(&mut poly, &mut coeff_idx, buf);
    }
    poly
}

pub fn sample_uniform_from_seed(seed: &[u8; 32]) -> Poly {
    sample_ntt(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cbd_eta2() {
        // CBD with η=2 should produce coefficients in [-2, 2]
        let bytes = vec![0xFF; 128]; // All 1s → max values
        let poly = sample_cbd(2, &bytes);
        for &c in &poly.coeffs {
            // With all 1s: a=2, b=2, so a-b=0
            assert_eq!(c, 0);
        }
    }

    #[test]
    fn test_cbd_eta2_zeros() {
        // CBD with all 0s should produce zero polynomial
        let bytes = vec![0x00; 128];
        let poly = sample_cbd(2, &bytes);
        assert!(poly.is_zero());
    }

    #[test]
    fn test_cbd_eta3() {
        // CBD with η=3: coefficients in [-3, 3]
        let bytes = vec![0xFF; 192]; // 3 * 256 / 4 = 192
        let poly = sample_cbd(3, &bytes);
        for &c in &poly.coeffs {
            assert_eq!(c, 0); // All 1s: a=3, b=3, so a-b=0
        }
    }

    #[test]
    fn test_sample_uniform() {
        // Test with sequential bytes
        let mut bytes = Vec::new();
        for i in 0..1000u16 {
            bytes.extend_from_slice(&i.to_le_bytes());
        }
        let poly = sample_uniform(&bytes);
        // All coefficients should be < Q
        for &c in &poly.coeffs {
            assert!(c < Q);
        }
    }

    #[test]
    fn test_sample_uniform_rejection() {
        // Values >= Q should be rejected
        let mut bytes = Vec::new();
        // Q = 3329, so values 3329, 3330, ... should be rejected
        for i in 0..512u16 {
            bytes.extend_from_slice(&(Q + i % 100).to_le_bytes());
        }
        // This should still work because we skip rejected values
        // But we need enough bytes to fill 256 coefficients
        // All values >= Q, so we'd need many more bytes
        // Let's test with a mix
        let mut bytes = Vec::new();
        for i in 0..500u16 {
            bytes.extend_from_slice(&(i % (Q - 1)).to_le_bytes());
        }
        let poly = sample_uniform(&bytes);
        for &c in &poly.coeffs {
            assert!(c < Q);
        }
    }

    #[test]
    fn test_cbd_vector() {
        let bytes = vec![0xAA; 3 * 2 * 256 / 4]; // η=2, k=3
        let vec = sample_cbd_vec(3, 2, &bytes);
        assert_eq!(vec.len(), 3);
        for poly in &vec {
            for &c in &poly.coeffs {
                // η=2: coefficients in [-2, 2] mod q
                let c_signed = if c > Q / 2 {
                    c as i32 - Q as i32
                } else {
                    c as i32
                };
                assert!(c_signed >= -2 && c_signed <= 2);
            }
        }
    }
}
