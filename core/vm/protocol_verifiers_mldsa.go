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

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
)

// mldsa65Verifier implements the PoC ML-DSA-65 (FIPS 204) protocol verifier:
// it reports whether proof, pk (1952 bytes) || sig (3309 bytes), is a valid
// ML-DSA-65 signature of msg, with an empty context string, under the public
// key pk whose keccak256 hash is key.
func mldsa65Verifier(input []byte) bool {
	if len(input) != params.FrameTxClaimLength+mldsa65PublicKeySize+mldsa65SignatureSize {
		return false
	}
	pkBytes := input[params.FrameTxClaimLength : params.FrameTxClaimLength+mldsa65PublicKeySize]
	if !bytes.Equal(input[:32], crypto.Keccak256(pkBytes)) {
		return false
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pkBytes)
	if err != nil {
		return false
	}
	return mldsa.Verify(pk, input[32:64], input[params.FrameTxClaimLength+mldsa65PublicKeySize:], nil) == nil
}
