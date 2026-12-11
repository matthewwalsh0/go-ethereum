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
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/ethereum/go-ethereum/params"
)

// Encoding sizes of the PoC post-quantum protocol verifiers.
const (
	mldsa44PublicKeySize = 1312
	mldsa44SignatureSize = 2420

	slhdsaSHA2128sPublicKeySize = 32
	slhdsaSHA2128sSignatureSize = 7856
)

// slhdsaSHA2128sVerifier implements the PoC SLH-DSA-SHA2-128s (FIPS 205)
// protocol verifier: it reports whether proof, a 7856-byte signature, is a
// valid pure SLH-DSA-SHA2-128s signature of msg, with an empty context
// string, under the public key key.
func slhdsaSHA2128sVerifier(input []byte) bool {
	if len(input) != params.FrameTxClaimLength+slhdsaSHA2128sSignatureSize {
		return false
	}
	pk := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
	if err := pk.UnmarshalBinary(input[:slhdsaSHA2128sPublicKeySize]); err != nil {
		return false
	}
	return slhdsa.Verify(&pk, slhdsa.NewMessage(input[32:64]), input[params.FrameTxClaimLength:], nil)
}
