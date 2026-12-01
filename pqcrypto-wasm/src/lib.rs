use base64::{engine::general_purpose::STANDARD, Engine as _};
use wasm_bindgen::prelude::*;

// ============================================================================
// Encoding/Decoding Helpers
// ============================================================================

fn decode_input(s: &str, expected_len: usize) -> Result<(Vec<u8>, bool), String> {
    let trimmed = s.trim();

    // Check if it has definite base64 characters
    let has_b64_chars = trimmed
        .chars()
        .any(|c| matches!(c, 'g'..='z' | 'G'..='Z' | '+' | '/' | '='));

    if has_b64_chars {
        let decoded = STANDARD
            .decode(trimmed)
            .map_err(|e| format!("Invalid base64 encoding: {}", e))?;
        if decoded.len() != expected_len {
            return Err(format!(
                "Invalid length: expected {} bytes, got {}",
                expected_len,
                decoded.len()
            ));
        }
        return Ok((decoded, true));
    }

    // Check if it's hex by trying to decode it
    if let Ok(decoded) = hex::decode(trimmed) {
        if decoded.len() == expected_len {
            return Ok((decoded, false));
        }
    }

    // Otherwise, try decoding as base64
    if let Ok(decoded) = STANDARD.decode(trimmed) {
        if decoded.len() == expected_len {
            return Ok((decoded, true));
        }
    }

    Err(format!(
        "Input does not match expected length of {} bytes as hex or base64",
        expected_len
    ))
}

fn encode_output(bytes: &[u8], use_b64: bool) -> String {
    if use_b64 {
        STANDARD.encode(bytes)
    } else {
        hex::encode(bytes)
    }
}

// ============================================================================
// ML-KEM-768
// ============================================================================

#[wasm_bindgen]
pub struct MlKemKeyPair {
    pubkey: String,
    seckey: String,
}

#[wasm_bindgen]
impl MlKemKeyPair {
    #[wasm_bindgen(getter)]
    pub fn public_key(&self) -> String {
        self.pubkey.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn secret_key(&self) -> String {
        self.seckey.clone()
    }
}

#[wasm_bindgen]
pub struct MlKemEncapsResult {
    ciphertext: String,
    shared_secret: String,
}

#[wasm_bindgen]
impl MlKemEncapsResult {
    #[wasm_bindgen(getter)]
    pub fn ciphertext(&self) -> String {
        self.ciphertext.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn shared_secret(&self) -> String {
        self.shared_secret.clone()
    }
}

#[wasm_bindgen]
pub fn ml_kem_768_keygen() -> MlKemKeyPair {
    let (pk, sk) = pqcrypto_kem::api::keygen();
    MlKemKeyPair {
        pubkey: hex::encode(pk.to_bytes()),
        seckey: hex::encode(sk.to_bytes()),
    }
}

#[wasm_bindgen]
pub fn ml_kem_768_encapsulate(pk_hex_or_b64: &str) -> Result<MlKemEncapsResult, String> {
    let (pk_bytes, is_b64) = decode_input(pk_hex_or_b64, 1184)?;
    let pk = pqcrypto_kem::api::MlKem768PublicKey::from_bytes(&pk_bytes)
        .map_err(|e| format!("Invalid public key: {}", e))?;
    let (ct, ss) =
        pqcrypto_kem::api::encapsulate(&pk).map_err(|e| format!("Encapsulation failed: {}", e))?;
    Ok(MlKemEncapsResult {
        ciphertext: encode_output(ct.as_bytes(), is_b64),
        shared_secret: encode_output(ss.as_bytes(), is_b64),
    })
}

#[wasm_bindgen]
pub fn ml_kem_768_decapsulate(sk_hex_or_b64: &str, ct_hex_or_b64: &str) -> Result<String, String> {
    let (sk_bytes, sk_is_b64) = decode_input(sk_hex_or_b64, 2400)?;
    let (ct_bytes, ct_is_b64) = decode_input(ct_hex_or_b64, 1088)?;
    let is_b64 = sk_is_b64 || ct_is_b64;

    let sk = pqcrypto_kem::api::MlKem768SecretKey::from_bytes(&sk_bytes)
        .map_err(|e| format!("Invalid secret key: {}", e))?;

    let mut ct_arr = [0u8; pqcrypto_kem::CT_LEN];
    ct_arr.copy_from_slice(&ct_bytes);
    let ct = pqcrypto_kem::api::MlKem768Ciphertext::from_bytes(&ct_arr);

    let ss = pqcrypto_kem::api::decapsulate(&sk, &ct)
        .map_err(|e| format!("Decapsulation failed: {}", e))?;
    Ok(encode_output(ss.as_bytes(), is_b64))
}

// ============================================================================
// ML-DSA-65
// ============================================================================

#[wasm_bindgen]
pub struct MlDsaKeyPair {
    pubkey: String,
    seckey: String,
}

#[wasm_bindgen]
impl MlDsaKeyPair {
    #[wasm_bindgen(getter)]
    pub fn public_key(&self) -> String {
        self.pubkey.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn secret_key(&self) -> String {
        self.seckey.clone()
    }
}

#[wasm_bindgen]
pub fn ml_dsa_65_keygen() -> MlDsaKeyPair {
    let (pk, sk) = pqcrypto_sign::api::keygen();
    MlDsaKeyPair {
        pubkey: hex::encode(pk.to_bytes()),
        seckey: hex::encode(sk.to_bytes()),
    }
}

#[wasm_bindgen]
pub fn ml_dsa_65_sign(sk_hex_or_b64: &str, message: &[u8]) -> Result<String, String> {
    let (sk_bytes, is_b64) = decode_input(sk_hex_or_b64, 2912)?;
    let sk = pqcrypto_sign::api::MlDsa65SecretKey::from_bytes(&sk_bytes)
        .map_err(|e| format!("Invalid secret key: {}", e))?;
    let sig = pqcrypto_sign::api::sign(&sk, message)
        .map_err(|e| format!("Signing failed: {}", e))?;
    Ok(encode_output(&sig.to_bytes(), is_b64))
}

#[wasm_bindgen]
pub fn ml_dsa_65_verify(
    pk_hex_or_b64: &str,
    message: &[u8],
    sig_hex_or_b64: &str,
) -> Result<bool, String> {
    let (pk_bytes, _pk_is_b64) = decode_input(pk_hex_or_b64, 1952)?;
    let (sig_bytes, _sig_is_b64) = decode_input(sig_hex_or_b64, 6704)?;
    let pk = pqcrypto_sign::api::MlDsa65PublicKey::from_bytes(&pk_bytes)
        .map_err(|e| format!("Invalid public key: {}", e))?;
    let sig = pqcrypto_sign::api::MlDsa65Signature::from_bytes(&sig_bytes)
        .map_err(|e| format!("Invalid signature: {}", e))?;
    Ok(pqcrypto_sign::api::verify(&pk, message, &sig))
}

// ============================================================================
// SLH-DSA-SHA2-128s
// ============================================================================

#[wasm_bindgen]
pub struct SlhDsaKeyPair {
    pubkey: String,
    seckey: String,
}

#[wasm_bindgen]
impl SlhDsaKeyPair {
    #[wasm_bindgen(getter)]
    pub fn public_key(&self) -> String {
        self.pubkey.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn secret_key(&self) -> String {
        self.seckey.clone()
    }
}

#[wasm_bindgen]
pub fn slh_dsa_128s_keygen() -> SlhDsaKeyPair {
    let (pk, sk) = pqcrypto_sign::slh_dsa::keygen();
    SlhDsaKeyPair {
        pubkey: hex::encode(serialize_slh_pk(&pk)),
        seckey: hex::encode(serialize_slh_sk(&sk)),
    }
}

#[wasm_bindgen]
pub fn slh_dsa_128s_sign(sk_hex_or_b64: &str, message: &[u8]) -> Result<String, String> {
    let (sk_bytes, is_b64) = decode_input(sk_hex_or_b64, 64)?;
    let sk = deserialize_slh_sk(&sk_bytes)?;
    let sig = pqcrypto_sign::slh_dsa::sign(&sk, message);
    Ok(encode_output(&serialize_slh_sig(&sig), is_b64))
}

#[wasm_bindgen]
pub fn slh_dsa_128s_verify(
    pk_hex_or_b64: &str,
    message: &[u8],
    sig_hex_or_b64: &str,
) -> Result<bool, String> {
    let (pk_bytes, _pk_is_b64) = decode_input(pk_hex_or_b64, 32)?;
    let (sig_bytes, _sig_is_b64) = decode_input(sig_hex_or_b64, 7836)?;
    let pk = deserialize_slh_pk(&pk_bytes)?;
    let sig = deserialize_slh_sig(&sig_bytes)?;
    Ok(pqcrypto_sign::slh_dsa::verify(&pk, message, &sig))
}

// ============================================================================
// Serialization / Deserialization Helpers for SLH-DSA-SHA2-128s
// ============================================================================

fn take_16(bytes: &[u8], off: &mut usize) -> [u8; 16] {
    let out: [u8; 16] = bytes[*off..*off + 16].try_into().unwrap();
    *off += 16;
    out
}

fn take_vec_16(bytes: &[u8], off: &mut usize, count: usize) -> Vec<[u8; 16]> {
    (0..count).map(|_| take_16(bytes, off)).collect()
}

fn serialize_slh_pk(pk: &pqcrypto_sign::slh_dsa::SlhDsaPublicKey) -> Vec<u8> {
    [pk.pk_seed, pk.pk_root].concat()
}

fn deserialize_slh_pk(bytes: &[u8]) -> Result<pqcrypto_sign::slh_dsa::SlhDsaPublicKey, String> {
    if bytes.len() != 32 {
        return Err(format!("Invalid public key length: expected 32, got {}", bytes.len()));
    }
    let mut off = 0;
    Ok(pqcrypto_sign::slh_dsa::SlhDsaPublicKey {
        pk_seed: take_16(bytes, &mut off),
        pk_root: take_16(bytes, &mut off),
    })
}

fn serialize_slh_sk(sk: &pqcrypto_sign::slh_dsa::SlhDsaSecretKey) -> Vec<u8> {
    [sk.sk_seed, sk.prf_key, sk.pk_seed, sk.pk_root].concat()
}

fn deserialize_slh_sk(bytes: &[u8]) -> Result<pqcrypto_sign::slh_dsa::SlhDsaSecretKey, String> {
    if bytes.len() != 64 {
        return Err(format!("Invalid secret key length: expected 64, got {}", bytes.len()));
    }
    let mut off = 0;
    Ok(pqcrypto_sign::slh_dsa::SlhDsaSecretKey {
        sk_seed: take_16(bytes, &mut off),
        prf_key: take_16(bytes, &mut off),
        pk_seed: take_16(bytes, &mut off),
        pk_root: take_16(bytes, &mut off),
    })
}

fn serialize_slh_sig(sig: &pqcrypto_sign::slh_dsa::SlhDsaSignature) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(7836);
    bytes.extend_from_slice(&sig.r);
    for sk in &sig.fors_sig.0 {
        bytes.extend_from_slice(sk);
    }
    for path in &sig.fors_sig.1 {
        for node in path {
            bytes.extend_from_slice(node);
        }
    }
    for (auth_path, wots_sig) in &sig.ht_sig {
        for node in auth_path {
            bytes.extend_from_slice(node);
        }
        for wots_node in wots_sig {
            bytes.extend_from_slice(wots_node);
        }
    }
    bytes.extend_from_slice(&sig.tree_idx.to_le_bytes());
    bytes.extend_from_slice(&sig.leaf_idx.to_le_bytes());
    bytes
}

fn deserialize_slh_sig(bytes: &[u8]) -> Result<pqcrypto_sign::slh_dsa::SlhDsaSignature, String> {
    if bytes.len() != 7836 {
        return Err(format!("Invalid signature length: expected 7836, got {}", bytes.len()));
    }
    let mut off = 0;
    let r = take_16(bytes, &mut off);
    let sk_sig = take_vec_16(bytes, &mut off, 12);
    let auth_paths = (0..12).map(|_| take_vec_16(bytes, &mut off, 14)).collect();
    let ht_sig = (0..7)
        .map(|_| {
            let auth = take_vec_16(bytes, &mut off, 9);
            let wots: [[u8; 16]; 35] = std::array::from_fn(|_| take_16(bytes, &mut off));
            (auth, wots)
        })
        .collect();
    let tree_idx = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
    let leaf_idx = u32::from_le_bytes(bytes[off + 8..off + 12].try_into().unwrap());

    Ok(pqcrypto_sign::slh_dsa::SlhDsaSignature {
        r,
        fors_sig: (sk_sig, auth_paths),
        ht_sig,
        tree_idx,
        leaf_idx,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wasm_ml_kem_768_round_trip() {
        let keypair = ml_kem_768_keygen();
        let pk = keypair.public_key();
        let sk = keypair.secret_key();

        // 1. Hex test
        let enc = ml_kem_768_encapsulate(&pk).unwrap();
        let ct = enc.ciphertext();
        let ss1 = enc.shared_secret();

        let ss2 = ml_kem_768_decapsulate(&sk, &ct).unwrap();
        assert_eq!(ss1, ss2);

        // 2. Base64 test
        let pk_bytes = hex::decode(&pk).unwrap();
        let pk_b64 = STANDARD.encode(&pk_bytes);
        let enc_b64 = ml_kem_768_encapsulate(&pk_b64).unwrap();
        assert!(STANDARD.decode(enc_b64.ciphertext()).is_ok());

        let sk_bytes = hex::decode(&sk).unwrap();
        let sk_b64 = STANDARD.encode(&sk_bytes);
        let ss_b64 = ml_kem_768_decapsulate(&sk_b64, &enc_b64.ciphertext()).unwrap();
        assert_eq!(enc_b64.shared_secret(), ss_b64);
    }

    #[test]
    fn test_wasm_ml_dsa_65_round_trip() {
        let keypair = ml_dsa_65_keygen();
        let pk = keypair.public_key();
        let sk = keypair.secret_key();

        let message = b"Hello WASM ML-DSA!";

        // Hex
        let sig = ml_dsa_65_sign(&sk, message).unwrap();
        let valid = ml_dsa_65_verify(&pk, message, &sig).unwrap();
        assert!(valid);

        let invalid = ml_dsa_65_verify(&pk, b"Wrong message", &sig).unwrap();
        assert!(!invalid);

        // Base64
        let sk_bytes = hex::decode(&sk).unwrap();
        let sk_b64 = STANDARD.encode(&sk_bytes);
        let sig_b64 = ml_dsa_65_sign(&sk_b64, message).unwrap();
        let _sig_bytes = STANDARD.decode(&sig_b64).unwrap();

        let pk_bytes = hex::decode(&pk).unwrap();
        let pk_b64 = STANDARD.encode(&pk_bytes);
        let valid_b64 = ml_dsa_65_verify(&pk_b64, message, &sig_b64).unwrap();
        assert!(valid_b64);
    }

    #[test]
    fn test_wasm_slh_dsa_128s_round_trip() {
        let keypair = slh_dsa_128s_keygen();
        let pk = keypair.public_key();
        let sk = keypair.secret_key();

        assert_eq!(pk.len(), 64); // hex representation of 32 bytes
        assert_eq!(sk.len(), 128); // hex representation of 64 bytes

        let message = b"Hello WASM SLH-DSA!";
        let sig = slh_dsa_128s_sign(&sk, message).unwrap();
        assert_eq!(sig.len(), 15672); // hex representation of 7836 bytes

        let valid = slh_dsa_128s_verify(&pk, message, &sig).unwrap();
        assert!(valid);

        let invalid = slh_dsa_128s_verify(&pk, b"Wrong message", &sig).unwrap();
        assert!(!invalid);

        // Base64 test
        let sk_bytes = hex::decode(&sk).unwrap();
        let sk_b64 = STANDARD.encode(&sk_bytes);
        let sig_b64 = slh_dsa_128s_sign(&sk_b64, message).unwrap();

        let pk_bytes = hex::decode(&pk).unwrap();
        let pk_b64 = STANDARD.encode(&pk_bytes);
        let valid_b64 = slh_dsa_128s_verify(&pk_b64, message, &sig_b64).unwrap();
        assert!(valid_b64);
    }

    #[test]
    fn test_wasm_ml_kem_768_boundary_conditions() {
        let valid_pk = hex::encode(vec![0u8; 1184]);
        let valid_sk = hex::encode(vec![0u8; 2400]);
        let valid_ct = hex::encode(vec![0u8; 1088]);
        for bad in ["", "0000", &format!("{}00", valid_pk)] {
            assert!(ml_kem_768_encapsulate(bad).is_err());
        }
        for bad_sk in ["", &format!("{}00", valid_sk)] {
            assert!(ml_kem_768_decapsulate(bad_sk, &valid_ct).is_err());
        }
        assert!(ml_kem_768_decapsulate(&valid_sk, "").is_err());
    }

    #[test]
    fn test_wasm_ml_dsa_65_boundary_conditions() {
        let valid_pk = hex::encode(vec![0u8; 1952]);
        let valid_sig = hex::encode(vec![0u8; 6704]);
        for bad_sk in ["", "0000"] {
            assert!(ml_dsa_65_sign(bad_sk, b"hello").is_err());
        }
        for bad_pk in ["", &hex::encode(vec![0u8; 100]), &format!("{}00", valid_pk)] {
            assert!(ml_dsa_65_verify(bad_pk, b"hello", &valid_sig).is_err());
        }
        for bad_sig in ["", &hex::encode(vec![0u8; 100]), &format!("{}00", valid_sig)] {
            assert!(ml_dsa_65_verify(&valid_pk, b"hello", bad_sig).is_err());
        }
        assert_eq!(ml_dsa_65_keygen().secret_key().len(), 5824);
    }

    #[test]
    fn test_wasm_slh_dsa_128s_boundary_conditions() {
        let valid_pk = hex::encode(vec![0u8; 32]);
        let valid_sig = hex::encode(vec![0u8; 7836]);
        for bad_len in [0, 63, 65] {
            assert!(slh_dsa_128s_sign(&hex::encode(vec![0u8; bad_len]), b"hello").is_err());
        }
        for bad_len in [0, 31] {
            assert!(slh_dsa_128s_verify(&hex::encode(vec![0u8; bad_len]), b"hello", &valid_sig).is_err());
        }
        for bad_len in [0, 7835] {
            assert!(slh_dsa_128s_verify(&valid_pk, b"hello", &hex::encode(vec![0u8; bad_len])).is_err());
        }
    }
}
