//! ML-KEM-768 Key Generation.
//!
//! Generates a public key and secret key pair according to FIPS 203 Section 5.1.
//!
//! Algorithm:
//! 1. Generate random seed d (32 bytes) and z (32 bytes)
//! 2. (ρ, σ) = G(d || k) — expand seed into matrix seed ρ and noise seed σ
//! 3. Generate matrix A_hat from ρ using sampleNTT
//! 4. Sample secret vector s from CBD_η₁(σ)
//! 5. Sample error vector e from CBD_η₁(σ)
//! 6. t = NTT⁻¹(A_hat · NTT(s)) + e  (in NTT domain: t_hat = A_hat · s_hat + e_hat)
//! 7. pk = (t_hat, ρ), sk = s_hat
//! 8. Return (pk, sk)

use pqcrypto_core::ntt::{ntt_forward, ntt_pointwise};
use pqcrypto_core::poly::Poly;
use pqcrypto_core::sampling::{sample_cbd, sample_ntt};
use pqcrypto_core::sym::{g, prf, sha3_256};
use pqcrypto_core::{N, Q};

use crate::{ETA1, K, PK_LEN, SEED_LEN, SK_LEN};
use zeroize::Zeroize;

/// A public key for ML-KEM-768.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    /// t_hat: NTT representation of t (k polynomials)
    pub t_hat: Vec<Poly>,
    /// ρ: matrix seed (32 bytes)
    pub rho: [u8; SEED_LEN],
}

/// A secret key for ML-KEM-768.
#[derive(Clone, Debug)]
pub struct SecretKey {
    /// s_hat: NTT representation of secret vector
    pub s_hat: Vec<Poly>,
    /// Hash of public key (for FO transform)
    pub pk_hash: [u8; SEED_LEN],
    /// Implicit rejection value z
    pub z: [u8; SEED_LEN],
    /// Full public key (needed for decapsulation re-encryption)
    pub pk: PublicKey,
}

impl zeroize::Zeroize for SecretKey {
    fn zeroize(&mut self) {
        for p in &mut self.s_hat {
            p.zeroize();
        }
        self.pk_hash.zeroize();
        self.z.zeroize();
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Generate matrix A_hat (or A_hat^T when `transpose` is true) from seed ρ.
pub(crate) fn generate_matrix_a(rho: &[u8; SEED_LEN], transpose: bool) -> Vec<Vec<Poly>> {
    let mut a_hat = vec![vec![Poly::zero(); K]; K];
    let mut seed_input = [0u8; SEED_LEN + 2];
    seed_input[..SEED_LEN].copy_from_slice(rho);

    for i in 0..K {
        for j in 0..K {
            let (first, second) = if transpose { (i, j) } else { (j, i) };
            seed_input[SEED_LEN] = first as u8;
            seed_input[SEED_LEN + 1] = second as u8;
            a_hat[i][j] = sample_ntt(&seed_input);
        }
    }

    a_hat
}

fn sample_ntt_cbd_vec(sigma: &[u8; SEED_LEN], nonce_base: usize) -> Vec<Poly> {
    (0..K)
        .map(|i| {
            let bytes = prf(ETA1, sigma, (nonce_base + i) as u8);
            let mut poly = sample_cbd(ETA1, &bytes);
            ntt_forward(&mut poly);
            poly
        })
        .collect()
}

/// Generate a key pair for ML-KEM-768 using the OS CSPRNG.
pub fn keygen() -> (PublicKey, SecretKey) {
    use rand::RngCore;

    let mut rng = rand::rng();
    let mut d = [0u8; SEED_LEN];
    let mut z = [0u8; SEED_LEN];
    rng.fill_bytes(&mut d);
    rng.fill_bytes(&mut z);

    keygen_internal(&d, &z)
}

/// Internal key generation with explicit seeds (for testing/KAT).
pub fn keygen_internal(d: &[u8; SEED_LEN], z: &[u8; SEED_LEN]) -> (PublicKey, SecretKey) {
    let mut g_input = [0u8; SEED_LEN + 1];
    g_input[..SEED_LEN].copy_from_slice(d);
    g_input[SEED_LEN] = K as u8;
    let g_out = g(&g_input);

    let rho: [u8; SEED_LEN] = g_out[..SEED_LEN].try_into().unwrap();
    let sigma: [u8; SEED_LEN] = g_out[SEED_LEN..2 * SEED_LEN].try_into().unwrap();

    let a_hat = generate_matrix_a(&rho, false);
    let s_hat = sample_ntt_cbd_vec(&sigma, 0);
    let e_hat = sample_ntt_cbd_vec(&sigma, K);

    let mut t_hat = vec![Poly::zero(); K];
    for i in 0..K {
        let mut sum = Poly::zero();
        for j in 0..K {
            sum = sum.add(&ntt_pointwise(&a_hat[i][j], &s_hat[j]));
        }
        t_hat[i] = sum.add(&e_hat[i]);
    }

    let pk = PublicKey { t_hat, rho };
    let pk_hash = sha3_256(&encode_pk(&pk));
    let sk = SecretKey {
        s_hat,
        pk_hash,
        z: *z,
        pk: pk.clone(),
    };

    (pk, sk)
}

fn encode_12bit(polys: &[Poly], bytes: &mut Vec<u8>) {
    for poly in polys {
        let mut acc: u32 = 0;
        let mut bits: u32 = 0;
        for &c in &poly.coeffs {
            acc |= (c as u32) << bits;
            bits += 12;
            while bits >= 8 {
                bytes.push((acc & 0xFF) as u8);
                acc >>= 8;
                bits -= 8;
            }
        }
        if bits > 0 {
            bytes.push((acc & 0xFF) as u8);
        }
    }
}

fn decode_12bit(bytes: &[u8], count: usize, label: &str) -> Result<(Vec<Poly>, usize), crate::KemError> {
    let mut polys = Vec::with_capacity(count);
    let mut offset = 0;

    for _ in 0..count {
        let mut coeffs = [0u16; N];
        let mut acc: u32 = 0;
        let mut bits: u32 = 0;
        let mut coeff_idx = 0;

        while coeff_idx < N && offset < bytes.len() {
            acc |= (bytes[offset] as u32) << bits;
            offset += 1;
            bits += 8;
            while bits >= 12 && coeff_idx < N {
                let coeff = (acc & 0xFFF) as u16;
                if coeff >= Q {
                    return Err(crate::KemError::SerializationError(format!(
                        "Coefficient >= q in {}",
                        label
                    )));
                }
                coeffs[coeff_idx] = coeff;
                acc >>= 12;
                bits -= 12;
                coeff_idx += 1;
            }
        }
        polys.push(Poly::from_coeffs(&coeffs));
    }

    Ok((polys, offset))
}

/// Encode public key to bytes: (t_hat compressed || ρ)
pub fn encode_pk(pk: &PublicKey) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(PK_LEN);
    encode_12bit(&pk.t_hat, &mut bytes);
    bytes.extend_from_slice(&pk.rho);
    bytes
}

/// Decode public key from bytes.
pub fn decode_pk(bytes: &[u8]) -> Result<PublicKey, crate::KemError> {
    if bytes.len() != PK_LEN {
        return Err(crate::KemError::SerializationError(format!(
            "Invalid public key length: expected {}, got {}",
            PK_LEN,
            bytes.len()
        )));
    }

    let (t_hat, offset) = decode_12bit(bytes, K, "public key")?;
    let rho: [u8; SEED_LEN] = bytes[offset..offset + SEED_LEN].try_into().unwrap();
    Ok(PublicKey { t_hat, rho })
}

/// Encode secret key to bytes.
pub fn encode_sk(sk: &SecretKey) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(SK_LEN);
    encode_12bit(&sk.s_hat, &mut bytes);
    bytes.extend_from_slice(&sk.pk_hash);
    bytes.extend_from_slice(&sk.z);
    bytes.extend_from_slice(&encode_pk(&sk.pk));
    bytes
}

/// Decode secret key from bytes.
pub fn decode_sk(bytes: &[u8]) -> Result<SecretKey, crate::KemError> {
    if bytes.len() != SK_LEN {
        return Err(crate::KemError::SerializationError(format!(
            "Invalid secret key length: expected {}, got {}",
            SK_LEN,
            bytes.len()
        )));
    }

    let (s_hat, mut offset) = decode_12bit(bytes, K, "secret key")?;
    let pk_hash: [u8; SEED_LEN] = bytes[offset..offset + SEED_LEN].try_into().unwrap();
    offset += SEED_LEN;
    let z: [u8; SEED_LEN] = bytes[offset..offset + SEED_LEN].try_into().unwrap();
    offset += SEED_LEN;
    let pk = decode_pk(&bytes[offset..])?;

    Ok(SecretKey { s_hat, pk_hash, z, pk })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keygen_produces_valid_keys() {
        let (pk, sk) = keygen();

        // Public key should have k polynomials
        assert_eq!(pk.t_hat.len(), K);
        // Secret key should have k polynomials
        assert_eq!(sk.s_hat.len(), K);
        // rho should be non-zero (with overwhelming probability)
        assert_ne!(pk.rho, [0u8; SEED_LEN]);
    }

    #[test]
    fn test_keygen_deterministic() {
        let d = [0x42u8; SEED_LEN];
        let z = [0x24u8; SEED_LEN];

        let (pk1, sk1) = keygen_internal(&d, &z);
        let (pk2, sk2) = keygen_internal(&d, &z);

        assert_eq!(pk1.rho, pk2.rho);
        assert_eq!(pk1.t_hat, pk2.t_hat);
        // s_hat should be the same for same seeds
        assert_eq!(sk1.s_hat, sk2.s_hat);
    }

    #[test]
    fn test_pk_encoding_round_trip() {
        let (pk, _) = keygen();
        let encoded = encode_pk(&pk);
        assert_eq!(encoded.len(), PK_LEN);

        let decoded = decode_pk(&encoded).unwrap();
        assert_eq!(decoded.rho, pk.rho);
        for i in 0..K {
            assert_eq!(decoded.t_hat[i], pk.t_hat[i]);
        }
    }

    #[test]
    fn test_sk_encoding_round_trip() {
        let (_, sk) = keygen();
        let encoded = encode_sk(&sk);
        let decoded = decode_sk(&encoded).unwrap();

        assert_eq!(decoded.pk_hash, sk.pk_hash);
        assert_eq!(decoded.z, sk.z);
        for i in 0..K {
            assert_eq!(decoded.s_hat[i], sk.s_hat[i]);
        }
    }

    #[test]
    fn test_keygen_different_seeds() {
        let d1 = [1u8; SEED_LEN];
        let z1 = [2u8; SEED_LEN];
        let d2 = [3u8; SEED_LEN];
        let z2 = [4u8; SEED_LEN];

        let (pk1, _) = keygen_internal(&d1, &z1);
        let (pk2, _) = keygen_internal(&d2, &z2);

        assert_ne!(pk1.rho, pk2.rho);
    }
}
