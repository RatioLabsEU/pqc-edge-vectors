// E9 adapter for the hbs-lms crate (Fraunhofer AISEC), which implements HSS and LMS.
// The crate takes the hash function as a type parameter. It is chosen here from the LMS typecode of the top-level
// public key (RFC 8554 and RFC 9858 numbering); with an unknown typecode the four are tried and "valid" is reported
// if any accepts. A panic is reported as "invalid:panic".
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
use hbs_lms::{Sha256_192, Sha256_256, Shake256_192, Shake256_256};
use std::io::{BufRead, Write};

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" { Vec::new() } else { hex::decode(s).expect("hex") }
}

fn run(fam: u8, msg: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    match fam {
        0 => hbs_lms::verify::<Sha256_256>(msg, sig, pk).is_ok(),
        1 => hbs_lms::verify::<Sha256_192>(msg, sig, pk).is_ok(),
        2 => hbs_lms::verify::<Shake256_256>(msg, sig, pk).is_ok(),
        _ => hbs_lms::verify::<Shake256_192>(msg, sig, pk).is_ok(),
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
        let fams: Vec<u8> = if pk.len() >= 8 {
            match u32::from_be_bytes([pk[4], pk[5], pk[6], pk[7]]) {
                0x05..=0x09 => vec![0],
                0x0a..=0x0e => vec![1],
                0x0f..=0x13 => vec![2],
                0x14..=0x18 => vec![3],
                _ => vec![0, 1, 2, 3],
            }
        } else { vec![0, 1, 2, 3] };
        let r = std::panic::catch_unwind(|| fams.iter().any(|&f| run(f, &msg, &sig, &pk)));
        let s = match r { Ok(true) => "valid", Ok(false) => "invalid", Err(_) => "invalid:panic" };
        writeln!(out, "{} {}", t[0], s).unwrap();
    }
}
