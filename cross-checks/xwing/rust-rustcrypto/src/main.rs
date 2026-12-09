// E14 adapter for the RustCrypto x-wing crate. First argument: the vectors; second: "accept" (DecapsulationKey, which
// accepts an all-zero X25519 output) or "reject" (DecapsulationKeyRejectNonContrib). The types have a fixed size, so
// an input of another length is reported as ERR:size.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
use kem::{Decapsulate, TryDecapsulate};
use std::io::{BufRead, Write};
use x_wing::{Ciphertext, DecapsulationKey, DecapsulationKeyRejectNonContrib, EncapsulationKey};

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" { Vec::new() } else { hex::decode(s).expect("hex") }
}

fn one(t: &[&str], reject: bool) -> String {
    if t[0] == "D" {
        let (sk, c) = (unhex(t[3]), unhex(t[4]));
        let (Ok(sk), Ok(c)) = (<[u8; 32]>::try_from(&sk[..]), <[u8; 1120]>::try_from(&c[..])) else {
            return "ERR:size".into();
        };
        let ct: Ciphertext = c.into();
        if reject {
            match DecapsulationKeyRejectNonContrib::from(sk).try_decapsulate(&ct) {
                Ok(ss) => hex::encode(ss),
                Err(_) => "ERR:noncontributory".into(),
            }
        } else {
            hex::encode(DecapsulationKey::from(sk).decapsulate(&ct))
        }
    } else {
        let (ek, es) = (unhex(t[3]), unhex(t[4]));
        let Ok(es) = <[u8; 64]>::try_from(&es[..]) else { return "ERR:size".into() };
        if ek.len() != 1216 {
            return "ERR:size".into();
        }
        match EncapsulationKey::try_from(&ek[..]) {
            Err(_) => "ERR:key".into(),
            Ok(k) => {
                let (ct, ss) = k.encapsulate_deterministic(&es.into());
                format!("{}:{}", hex::encode(ct), hex::encode(ss))
            }
        }
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let reject = a.get(2).map(|s| s == "reject").unwrap_or(false);
    let f = std::io::BufReader::new(std::fs::File::open(&a[1]).expect("open"));
    let out = std::io::stdout();
    let mut out = out.lock();
    for line in f.lines() {
        let line = line.unwrap();
        let t: Vec<&str> = line.split_whitespace().collect();
        if t.len() < 6 { continue; }
        writeln!(out, "{} {} {}", t[0], t[1], one(&t, reject)).unwrap();
    }
}
