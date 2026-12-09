// E14 adapter for the X-Wing of Cloudflare CIRCL (kem/xwing). A panic or an error is reported as ERR.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/cloudflare/circl/kem/xwing"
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

func one(t []string) (out string) {
	defer func() {
		if r := recover(); r != nil {
			out = "ERR:panic"
		}
	}()
	if t[0] == "D" {
		return hex.EncodeToString(xwing.Decapsulate(unhex(t[4]), unhex(t[3])))
	}
	ss, ct, err := xwing.Encapsulate(unhex(t[3]), unhex(t[4]))
	if err != nil {
		return "ERR:error"
	}
	return hex.EncodeToString(ct) + ":" + hex.EncodeToString(ss)
}

func main() {
	f, _ := os.Open(os.Args[1])
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		t := strings.Fields(sc.Text())
		if len(t) < 6 {
			continue
		}
		fmt.Printf("%s %s %s\n", t[0], t[1], one(t))
	}
}
