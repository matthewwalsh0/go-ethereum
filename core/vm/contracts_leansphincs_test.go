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
	"testing"

	leanpq "github.com/ethereum/lean-pq-bindings/bindings/go"

	"github.com/ethereum/go-ethereum/common"
)

func TestLeanSphincsVerify(t *testing.T) {
	var seed [32]byte
	for i := range seed {
		seed[i] = 7
	}
	key, err := leanpq.SphincsSecretKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	pk, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	// Matches the public key of the WebAssembly build used by the wallet.
	if want := common.FromHex("94432d993a41e34326a119a6694f1700689dd0c5434a4cfec0da0cc01501e5ca"); !bytes.Equal(pk[:], want) {
		t.Fatalf("public key %x", pk)
	}
	msg := [32]byte{9}
	sig, err := key.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	input := append(append(pk[:], msg[:]...), sig[:]...)
	p := &leanSphincsVerify{}
	if out, _ := p.Run(input); !bytes.Equal(out, true32Byte) {
		t.Fatalf("valid signature: %x", out)
	}
	input[leanSphincsPublicKeySize] ^= 1
	if out, _ := p.Run(input); len(out) != 0 {
		t.Fatalf("tampered message: %x", out)
	}
	if out, _ := p.Run(input[:10]); len(out) != 0 {
		t.Fatalf("short input: %x", out)
	}
}
