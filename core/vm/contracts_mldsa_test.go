//go:build go1.27

// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package vm

import (
	"bytes"
	"crypto/mldsa"
	"testing"
)

func TestMLDSAVerify(t *testing.T) {
	seed := bytes.Repeat([]byte{0x42}, 32)
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey().Bytes()
	msg := bytes.Repeat([]byte{0x01}, 32)
	sig, err := sk.Sign(nil, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	input := append(append(append([]byte{}, pk...), msg...), sig...)

	c := &mldsaVerify{}
	out, err := c.Run(input)
	if err != nil || !bytes.Equal(out, true32Byte) {
		t.Fatalf("valid signature rejected: %x %v", out, err)
	}
	input[len(input)-1] ^= 0xff
	if out, _ := c.Run(input); len(out) != 0 {
		t.Fatal("tampered signature accepted")
	}
	if out, _ := c.Run(input[:100]); len(out) != 0 {
		t.Fatal("short input accepted")
	}
}
