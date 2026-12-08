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
	leanpq "github.com/ethereum/lean-pq-bindings/bindings/go"

	"github.com/ethereum/go-ethereum/common"
)

// Experimental leanSPHINCS verification precompile, using leanVM through the
// lean-pq bindings.
//
// Input:  pk (32 bytes) || msg (32 bytes) || sig (7740 bytes)
// Output: 32-byte 1 on success, empty otherwise.
const (
	leanSphincsPublicKeySize   = 32
	leanSphincsMessageSize     = 32
	leanSphincsSignatureSize   = len(leanpq.SphincsSignature{})
	leanSphincsVerifyInputSize = leanSphincsPublicKeySize + leanSphincsMessageSize + leanSphincsSignatureSize
	// Roughly 515 Keccak-f permutations of verification work.
	leanSphincsVerifyGas = 20000
)

// LeanSphincsVerifyAddress is the address of the experimental leanSPHINCS verifier.
var LeanSphincsVerifyAddress = common.BytesToAddress([]byte{0x13})

type leanSphincsVerify struct{}

func (c *leanSphincsVerify) RequiredGas(input []byte) uint64 {
	return leanSphincsVerifyGas
}

func (c *leanSphincsVerify) Run(input []byte) ([]byte, error) {
	if len(input) != leanSphincsVerifyInputSize {
		return nil, nil
	}
	var (
		pk  [leanSphincsPublicKeySize]byte
		msg [leanSphincsMessageSize]byte
		sig leanpq.SphincsSignature
	)
	copy(pk[:], input[:leanSphincsPublicKeySize])
	copy(msg[:], input[leanSphincsPublicKeySize:leanSphincsPublicKeySize+leanSphincsMessageSize])
	copy(sig[:], input[leanSphincsPublicKeySize+leanSphincsMessageSize:])
	if err := leanpq.SphincsVerify(pk, msg, sig); err != nil {
		return nil, nil
	}
	return true32Byte, nil
}

func (c *leanSphincsVerify) Name() string {
	return "LEANSPHINCSVERIFY"
}
