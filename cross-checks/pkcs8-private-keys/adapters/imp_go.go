// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
// E5 · Go. Import: crypto/x509.ParsePKCS8PrivateKey. In this Go release it returns
// *mldsa.PrivateKey for ML-DSA (seed form only) and has no ML-KEM case. Use: PrivateKey.Sign with empty options,
// mldsa.Verify on mldsa.NewPublicKey. A key of another type is reported as loaded without public key.
// Output format: see common.h. Usage: go run . <vectors.txt>
package main

import (
	"bufio"
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

var message = []byte("E5 use test: fixed message")

func params(ps string) (mldsa.Parameters, bool) {
	switch ps {
	case "ML-DSA-44":
		return mldsa.MLDSA44(), true
	case "ML-DSA-65":
		return mldsa.MLDSA65(), true
	case "ML-DSA-87":
		return mldsa.MLDSA87(), true
	}
	return mldsa.Parameters{}, false
}

type candidate struct {
	label string
	pk    []byte
}

func add(c []candidate, label string, h string) []candidate {
	pk, _ := hex.DecodeString(h)
	if len(pk) == 0 {
		return c
	}
	for i := range c {
		if bytes.Equal(c[i].pk, pk) {
			c[i].label += "+" + label
			return c
		}
	}
	return append(c, candidate{label, pk})
}

func verify(ps string, pk, sig []byte) string {
	p, _ := params(ps)
	pub, err := mldsa.NewPublicKey(p, pk)
	if err != nil {
		return "pkfail"
	}
	if mldsa.Verify(pub, message, sig, nil) == nil {
		return "ok"
	}
	return "bad"
}

func main() {
	f, err := os.Open(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		c := strings.Split(sc.Text(), "|")
		if len(c) < 10 {
			continue
		}
		ps := c[0]
		out := ps + "|" + c[1] + "|"
		der, _ := hex.DecodeString(c[3])
		k, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			fmt.Println(out + "R||")
			continue
		}
		sk, ok := k.(*mldsa.PrivateKey)
		if !ok {
			fmt.Fprintf(os.Stderr, "%s|%s: loaded as %T\n", ps, c[1], k)
			fmt.Println(out + "L||")
			continue
		}
		own := sk.PublicKey().Bytes()
		var cand []candidate
		cand = add(cand, "own", hex.EncodeToString(own))
		cand = add(cand, "seed", c[4])
		cand = add(cand, "exp", c[5])
		if c[4] == "" && c[5] == "" {
			cand = add(cand, "base", c[6])
		}
		cand = add(cand, "control", c[7])
		use := []string{}
		sig, err := sk.Sign(nil, message, &mldsa.Options{})
		if err != nil {
			use = append(use, "sign:refused")
		} else {
			use = append(use, "sign:ok")
			for _, x := range cand {
				use = append(use, x.label+":"+verify(ps, x.pk, sig))
			}
		}
		fmt.Println(out + "P|" + hex.EncodeToString(own) + "|" + strings.Join(use, ","))
	}
}
