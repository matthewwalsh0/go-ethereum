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

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
)

func TestMLDSA44Verifier(t *testing.T) {
	v := protocolVerifiersBogota[params.MLDSA44VerifierAddress]
	if v.Gas != 4500 {
		t.Fatalf("gas %d, want 4500", v.Gas)
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.PublicKey().Bytes()
	msg := bytes.Repeat([]byte{0x01}, 32)
	sig, err := sk.Sign(nil, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	input := bytes.Join([][]byte{crypto.Keccak256(pk), msg, pk, sig}, nil)
	flip := func(i int) []byte {
		b := bytes.Clone(input)
		b[i] ^= 0xff
		return b
	}
	for _, test := range []struct {
		name  string
		input []byte
		want  bool
	}{
		{"valid", input, true},
		{"key not hash of pk", flip(0), false},
		{"tampered msg", flip(32), false},
		{"tampered pk", flip(64), false},
		{"tampered sig", flip(len(input) - 1), false},
		{"one byte short", input[:len(input)-1], false},
		{"one byte long", append(bytes.Clone(input), 0), false},
	} {
		if got := v.Verify(test.input); got != test.want {
			t.Errorf("%s: got %v, want %v", test.name, got, test.want)
		}
	}
}
