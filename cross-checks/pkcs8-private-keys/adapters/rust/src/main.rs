// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
// E5 · RustCrypto ml-kem and ml-dsa (exact versions in Cargo.toml). Import: DecodePrivateKey::from_pkcs8_der
// on DecapsulationKey<P> and SigningKey<P> (in these releases both read only the seed form). Public key: the
// encapsulation key or verifying key of the loaded key. Use: Encapsulate on an EncapsulationKey made from the
// candidate bytes and Decapsulate with the loaded key; Signer::try_sign (deterministic, empty context) and
// Verifier::verify on a VerifyingKey decoded from the candidate bytes.
// Output format: see common.h. Usage: pkcs8-rustcrypto <vectors.txt>
use std::io::{BufRead, BufReader};

use ml_dsa::{EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, Signature, SigningKey, VerifyingKey};
use ml_dsa::signature::{Keypair, SignatureEncoding, Signer, Verifier};
use ml_kem::pkcs8::DecodePrivateKey;
use ml_kem::{Decapsulate, Encapsulate, EncapsulationKey, Key, KeyExport, MlKem1024, MlKem512, MlKem768};

const MESSAGE: &[u8] = b"E5 use test: fixed message";

struct Cands(Vec<(String, Vec<u8>)>);

impl Cands {
    fn add(&mut self, label: &str, pk: &[u8]) {
        if pk.is_empty() {
            return;
        }
        for c in self.0.iter_mut() {
            if c.1 == pk {
                c.0.push('+');
                c.0.push_str(label);
                return;
            }
        }
        self.0.push((label.to_string(), pk.to_vec()));
    }
}

fn candidates(own: &[u8], f: &[&str]) -> Cands {
    let h = |s: &str| hex::decode(s).unwrap_or_default();
    let mut c = Cands(Vec::new());
    c.add("own", own);
    c.add("seed", &h(f[4]));
    c.add("exp", &h(f[5]));
    if f[4].is_empty() && f[5].is_empty() {
        c.add("base", &h(f[6]));
    }
    c.add("control", &h(f[7]));
    c
}

macro_rules! kem_case {
    ($P:ty, $der:expr, $f:expr) => {{
        match ml_kem::DecapsulationKey::<$P>::from_pkcs8_der($der) {
            Err(_) => "R||".to_string(),
            Ok(dk) => {
                let own = dk.encapsulation_key().to_bytes().to_vec();
                let cands = candidates(&own, $f);
                let mut use_ = Vec::new();
                for (label, pk) in cands.0.iter() {
                    let res = match Key::<EncapsulationKey<$P>>::try_from(pk.as_slice())
                        .ok()
                        .and_then(|k| EncapsulationKey::<$P>::new(&k).ok())
                    {
                        None => "encfail",
                        Some(ek) => {
                            let (ct, k1) = ek.encapsulate();
                            let k2 = dk.decapsulate(&ct);
                            if k1 == k2 { "ok" } else { "mismatch" }
                        }
                    };
                    use_.push(format!("{}:{}", label, res));
                }
                format!("P|{}|{}", hex::encode(&own), use_.join(","))
            }
        }
    }};
}

macro_rules! dsa_case {
    ($P:ty, $der:expr, $f:expr) => {{
        match SigningKey::<$P>::from_pkcs8_der($der) {
            Err(_) => "R||".to_string(),
            Ok(sk) => {
                let own = sk.verifying_key().encode().to_vec();
                let cands = candidates(&own, $f);
                let mut use_ = Vec::new();
                match sk.try_sign(MESSAGE) {
                    Err(_) => use_.push("sign:refused".to_string()),
                    Ok(sig) => {
                        use_.push("sign:ok".to_string());
                        let sig_bytes = sig.to_bytes();
                        for (label, pk) in cands.0.iter() {
                            let res = match EncodedVerifyingKey::<$P>::try_from(pk.as_slice()) {
                                Err(_) => "pkfail",
                                Ok(enc) => {
                                    let vk = VerifyingKey::<$P>::decode(&enc);
                                    match Signature::<$P>::try_from(sig_bytes.as_ref()) {
                                        Ok(s) if vk.verify(MESSAGE, &s).is_ok() => "ok",
                                        _ => "bad",
                                    }
                                }
                            };
                            use_.push(format!("{}:{}", label, res));
                        }
                    }
                }
                format!("P|{}|{}", hex::encode(&own), use_.join(","))
            }
        }
    }};
}

fn main() {
    let path = std::env::args().nth(1).expect("usage: pkcs8-rustcrypto <vectors.txt>");
    let file = std::fs::File::open(path).expect("cannot open the vectors file");
    for line in BufReader::new(file).lines() {
        let line = line.expect("read error");
        let f: Vec<&str> = line.split('|').collect();
        if f.len() < 10 {
            continue;
        }
        let der = hex::decode(f[3]).unwrap_or_default();
        let r = match f[0] {
            "ML-KEM-512" => kem_case!(MlKem512, &der, &f),
            "ML-KEM-768" => kem_case!(MlKem768, &der, &f),
            "ML-KEM-1024" => kem_case!(MlKem1024, &der, &f),
            "ML-DSA-44" => dsa_case!(MlDsa44, &der, &f),
            "ML-DSA-65" => dsa_case!(MlDsa65, &der, &f),
            "ML-DSA-87" => dsa_case!(MlDsa87, &der, &f),
            _ => "N||".to_string(),
        };
        println!("{}|{}|{}", f[0], f[1], r);
    }
}
