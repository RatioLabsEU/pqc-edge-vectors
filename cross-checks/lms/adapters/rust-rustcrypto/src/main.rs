// E9 adapter for the RustCrypto lms-signature crate: LMS only (no HSS), SHA-256 with 32-byte output only.
// The crate is strongly typed: the parameter set is a type. It is chosen here from the LMS and LM-OTS typecodes of
// the public key. A vector is passed only when the HSS key says L = 1 and the HSS signature starts with Nspk = 0
// (the 4-byte prefixes are removed); otherwise "na:hss". Typecodes the crate does not have: "na:set".
// Only H5 and H10 are instantiated: with the H15, H20 and H25 types of 0.1.0-rc.2 this adapter did not compile.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
use lms_signature::lms::{
    LmsSha256M32H5, LmsSha256M32H10, Signature, VerifyingKey,
};
use lms_signature::ots::{LmsOtsSha256N32W1, LmsOtsSha256N32W2, LmsOtsSha256N32W4, LmsOtsSha256N32W8};
use signature::Verifier;
use std::io::{BufRead, Write};

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" { Vec::new() } else { hex::decode(s).expect("hex") }
}

macro_rules! go {
    ($mode:ty, $pk:expr, $msg:expr, $sig:expr) => {{
        match VerifyingKey::<$mode>::try_from($pk) {
            Err(_) => "keyreject",
            Ok(k) => match Signature::<$mode>::try_from($sig) {
                Err(_) => "invalid:parse",
                Ok(s) => if k.verify($msg, &s).is_ok() { "valid" } else { "invalid" },
            },
        }
    }};
}

fn one(pk: &[u8], msg: &[u8], sig: &[u8]) -> &'static str {
    if pk.len() < 4 || pk[..4] != [0, 0, 0, 1] || sig.len() < 4 || sig[..4] != [0, 0, 0, 0] {
        return "na:hss";
    }
    let (pk, sig) = (&pk[4..], &sig[4..]);
    if pk.len() < 8 {
        return "keyreject";
    }
    let lms = u32::from_be_bytes([pk[0], pk[1], pk[2], pk[3]]);
    let ots = u32::from_be_bytes([pk[4], pk[5], pk[6], pk[7]]);
    macro_rules! by_ots {
        ($l:ident) => {
            match ots {
                1 => go!($l<LmsOtsSha256N32W1>, pk, msg, sig),
                2 => go!($l<LmsOtsSha256N32W2>, pk, msg, sig),
                3 => go!($l<LmsOtsSha256N32W4>, pk, msg, sig),
                4 => go!($l<LmsOtsSha256N32W8>, pk, msg, sig),
                _ => "na:set",
            }
        };
    }
    match lms {
        5 => by_ots!(LmsSha256M32H5),
        6 => by_ots!(LmsSha256M32H10),
        _ => "na:set",
    }
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let path = std::env::args().nth(1).expect("file");
    let f = std::io::BufReader::new(std::fs::File::open(path).expect("open"));
    let out = std::io::stdout();
    let mut out = out.lock();
    for line in f.lines() {
        let line = line.unwrap();
        let t: Vec<&str> = line.split_whitespace().collect();
        if t.len() < 5 { continue; }
        let (pk, msg, sig) = (unhex(t[2]), unhex(t[3]), unhex(t[4]));
        let r = std::panic::catch_unwind(|| one(&pk, &msg, &sig));
        writeln!(out, "{} {}", t[0], r.unwrap_or("invalid:panic")).unwrap();
    }
}
