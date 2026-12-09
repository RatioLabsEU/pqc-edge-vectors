// E9 adapter for github.com/trailofbits/lms-go, which implements LMS (no HSS).
// A vector is passed to it only when the HSS key says L = 1 and the HSS signature starts with Nspk = 0; the 4-byte
// prefixes are removed. Any other vector tests the HSS layer: "na:hss". A panic is reported as "invalid:panic".
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/trailofbits/lms-go/lms/lms"
)

func unhex(s string) []byte {
	if s == "-" {
		return []byte{}
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func one(pk, msg, sig []byte) (out string) {
	defer func() {
		if r := recover(); r != nil {
			out = "invalid:panic"
		}
	}()
	if len(pk) < 4 || binary.BigEndian.Uint32(pk) != 1 || len(sig) < 4 || binary.BigEndian.Uint32(sig) != 0 {
		return "na:hss"
	}
	pub, err := lms.LmsPublicKeyFromBytes(pk[4:])
	if err != nil {
		return "keyreject"
	}
	s, err := lms.LmsSignatureFromBytes(sig[4:])
	if err != nil {
		return "invalid:parse"
	}
	if pub.Verify(msg, s) {
		return "valid"
	}
	return "invalid"
}

func main() {
	f, err := os.Open(os.Args[1])
	if err != nil {
		panic(err)
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<26)
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	for sc.Scan() {
		t := strings.Fields(sc.Text())
		if len(t) < 5 {
			continue
		}
		fmt.Fprintf(w, "%s %s\n", t[0], one(unhex(t[2]), unhex(t[3]), unhex(t[4])))
	}
}
