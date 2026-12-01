use pqcrypto_core::sym::sha3_256;

fn assert_hash_eq(name: &str, bytes: &[u8], expected_hex: &str) {
    let hash_hex: String = sha3_256(bytes).iter().map(|b| format!("{:02x}", b)).collect();
    assert_eq!(hash_hex, expected_hex, "Hash mismatch for {}", name);
}

fn decode_hex<const N: usize>(s: &str) -> [u8; N] {
    let bytes: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("invalid hex"))
        .collect();
    bytes.try_into().expect("unexpected hex length")
}

fn run_ml_kem_kat(
    d: &[u8; 32],
    z: &[u8; 32],
    m: &[u8; 32],
    exp: (&str, &str, &str, &str),
) {
    let (pk, sk) = pqcrypto_kem::api::keygen_internal(d, z);
    let (pk_bytes, sk_bytes) = (pk.to_bytes(), sk.to_bytes());
    assert_hash_eq("ML-KEM-768 PK", &pk_bytes, exp.0);
    assert_hash_eq("ML-KEM-768 SK", &sk_bytes, exp.1);

    let (pk2, sk2) = pqcrypto_kem::api::keygen_internal(d, z);
    assert_eq!(pk_bytes, pk2.to_bytes());
    assert_eq!(sk_bytes, sk2.to_bytes());

    let (ct, ss) = pqcrypto_kem::api::encapsulate_internal(&pk, m).unwrap();
    assert_hash_eq("ML-KEM-768 CT", ct.as_bytes(), exp.2);
    assert_hash_eq("ML-KEM-768 SS", ss.as_bytes(), exp.3);

    let (ct2, ss2) = pqcrypto_kem::api::encapsulate_internal(&pk, m).unwrap();
    assert_eq!(ct.as_bytes(), ct2.as_bytes());
    assert_eq!(ss.as_bytes(), ss2.as_bytes());
    assert_eq!(ss.as_bytes(), pqcrypto_kem::api::decapsulate(&sk, &ct).unwrap().as_bytes());
}

fn run_ml_dsa_kat(
    zeta: &[u8; 32],
    msg: &[u8],
    rnd: &[u8; 32],
    exp: (&str, &str, &str),
) {
    let (pk, sk) = pqcrypto_sign::api::keygen_internal(zeta);
    let (pk_bytes, sk_bytes) = (pk.to_bytes(), sk.to_bytes());
    assert_hash_eq("ML-DSA-65 PK", &pk_bytes, exp.0);
    assert_hash_eq("ML-DSA-65 SK", &sk_bytes, exp.1);

    let (pk2, sk2) = pqcrypto_sign::api::keygen_internal(zeta);
    assert_eq!(pk_bytes, pk2.to_bytes());
    assert_eq!(sk_bytes, sk2.to_bytes());

    let sig = pqcrypto_sign::api::sign_internal(&sk, msg, rnd).unwrap();
    let sig_bytes = sig.to_bytes();
    assert_hash_eq("ML-DSA-65 SIG", &sig_bytes, exp.2);
    assert_eq!(sig_bytes, pqcrypto_sign::api::sign_internal(&sk, msg, rnd).unwrap().to_bytes());
    assert!(pqcrypto_sign::api::verify(&pk, msg, &sig));
}

fn run_slh_dsa_kat(
    sk_seed: [u8; 16],
    prf_key: [u8; 16],
    pk_seed: [u8; 16],
    msg: &'static [u8],
    opt_rand: [u8; 16],
    exp_pk_seed: &str,
    exp_pk_root: &str,
    exp_sig: &'static str,
) {
    let (pk, sk) = pqcrypto_sign::slh_dsa::keygen_internal(&sk_seed, &prf_key, &pk_seed);
    assert_hash_eq("SLH-DSA-128s PK_SEED", &pk.pk_seed, exp_pk_seed);
    assert_hash_eq("SLH-DSA-128s PK_ROOT", &pk.pk_root, exp_pk_root);

    let (pk2, sk2) = pqcrypto_sign::slh_dsa::keygen_internal(&sk_seed, &prf_key, &pk_seed);
    assert_eq!(pk.pk_seed, pk2.pk_seed);
    assert_eq!(pk.pk_root, pk2.pk_root);
    assert_eq!(sk.sk_seed, sk2.sk_seed);
    assert_eq!(sk.prf_key, sk2.prf_key);

    std::thread::Builder::new()
        .name("slh_dsa_sign_thread".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let sig = pqcrypto_sign::slh_dsa::sign_internal(&sk, msg, &opt_rand);
            let mut sig_bytes = Vec::new();
            sig_bytes.extend_from_slice(&sig.r);
            for val in &sig.fors_sig.0 {
                sig_bytes.extend_from_slice(val);
            }
            for path in &sig.fors_sig.1 {
                for val in path {
                    sig_bytes.extend_from_slice(val);
                }
            }
            for (auth_path, siblings) in &sig.ht_sig {
                for val in auth_path {
                    sig_bytes.extend_from_slice(val);
                }
                for val in siblings {
                    sig_bytes.extend_from_slice(val);
                }
            }
            assert_hash_eq("SLH-DSA-128s SIG", &sig_bytes, exp_sig);
            assert!(pqcrypto_sign::slh_dsa::verify(&pk, msg, &sig));
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn test_ml_kem_768_kat() {
    run_ml_kem_kat(
        &[0x01u8; 32],
        &[0x02u8; 32],
        &[0x03u8; 32],
        (
            "605a1583f2f42c2622d4bb3714033272ba2528b8257fe30aeca1f7d2d88d4d8b",
            "367250dc206192f0109a2dc4674ec4e38eb0b8ff04caf9d0bfd9979c2512e204",
            "a4c55e7793613283daf010b7263e7e1b00234f9edbdf37dabd1834a8e96ffbc0",
            "6f08ef3a9d5d06345f305fd408bc15afb1db48fb7de3aec4eda409db6cb858d6",
        ),
    );
}

#[test]
fn test_ml_dsa_65_kat() {
    run_ml_dsa_kat(
        &[0x01u8; 32],
        b"ML-DSA KAT test message",
        &[0x02u8; 32],
        (
            "f3df70f1edfc742f683032980e37021752b5b5d73330e301853635bba6a0a905",
            "f4bcd787b8981fba4039dbc933023f2c842295ca3eb2ba7603bad8c580f08781",
            "990aac924a7c82c91f7a0d9db691641715b10787078f16a3cd74af1f8128c59e",
        ),
    );
}

#[test]
fn test_slh_dsa_128s_kat() {
    run_slh_dsa_kat(
        [0x01u8; 16],
        [0x02u8; 16],
        [0x03u8; 16],
        b"SLH-DSA KAT test message",
        [0x04u8; 16],
        "180f21546ec618e854cd75c469686da6370ab1643e1d52a25f9cac3ecd213532",
        "96dd59b4b6ab40b4f5e7a717e5536aec4d84d4b7ce9d47c45483a6c1c21f393c",
        "a7fe8e46d183f2bf9668d77ef0a47879b41731c6de0b5096e470b7a2a7295296",
    );
}

#[test]
fn test_ml_kem_768_acvp_kat() {
    run_ml_kem_kat(
        &decode_hex("d4c184a441e8c9528e578c93b3b4bf2a64c484a441e8c9528e578c93b3b4bf2a"),
        &decode_hex("24a73693240bc973e7e2c9ef802e3b2e59dfbe823528b9d03d3cbe76bd7a1b02"),
        &decode_hex("4a9b5f903a2072a392cbbd4c82c3f87c938d281a95e7c8b0e8c89b2b2b1a1a5b"),
        (
            "18046e61f02a02b76461d09a3aecd3b91a2eec39e92e51123cd1846848c97a38",
            "07389c0c4c47e178cc9719e46c16d833297ac31d084416252c2cbcda62868ab9",
            "a987bf90d8ab7f6a5bb8c4d6c03dfe951e4b4a18309f755bb818bd4a1606ab55",
            "7cb07ae12f31a1e0a591eed7498990c9ed0694e915e4f733a24b47f95cafe6f0",
        ),
    );
}

#[test]
fn test_ml_dsa_65_acvp_kat() {
    run_ml_dsa_kat(
        &decode_hex("7c3bcbc52cf91f1b2b8d5a2d04f2f0fcf0bcfad6f73e721a3dc8f64585bc6c85"),
        b"ML-DSA KAT test message",
        &decode_hex("24a73693240bc973e7e2c9ef802e3b2e59dfbe823528b9d03d3cbe76bd7a1b02"),
        (
            "95a386b10c4b58d5ddcac20332cface1cdb330fdc81c852d358746b52ca83dd2",
            "88a22e9a0569216aa2ac7a88e41e423377745dc7a3f3252015da6df145bf0cfc",
            "c8f82c46b9c883db1fad4b72f9c2079ff3a88fd686a5b97270ba6675b3f31e3a",
        ),
    );
}

#[test]
fn test_slh_dsa_128s_acvp_kat() {
    run_slh_dsa_kat(
        decode_hex("7c3bcbc52cf91f1b2b8d5a2d04f2f0fc"),
        decode_hex("f0bcfad6f73e721a3dc8f64585bc6c85"),
        decode_hex("24a73693240bc973e7e2c9ef802e3b2e"),
        b"SLH-DSA KAT test message",
        decode_hex("59dfbe823528b9d03d3cbe76bd7a1b02"),
        "307d8b3505487a08efd162a55a7dd4535eae84677a13c21b1870ae18c07ae823",
        "77e2eb7eb48f5c007e3246855eb730bc4c565a3539d5c0971ca63caebfc18262",
        "7ec2aa57eb9a90565e82c6e773ac29637c4f5a3c863ed45d82d42db269879232",
    );
}
