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

// Package pqsig verifies the post-quantum signature schemes of the PQ devnet
// chains: ML-DSA-65 (FIPS 204) and SLH-DSA-SHA2-128s (FIPS 205), both in the
// pure variant with an empty context string.
package pqsig

import "github.com/cloudflare/circl/sign/slhdsa"

// Encoding sizes of the supported schemes.
const (
	MLDSA65PublicKeySize = 1952
	MLDSA65SignatureSize = 3309

	SLHDSASHA2128sPublicKeySize = 32
	SLHDSASHA2128sSignatureSize = 7856
)

// VerifyMLDSA65 reports whether sig is a valid ML-DSA-65 signature of msg
// under the public key pk.
func VerifyMLDSA65(pk, msg, sig []byte) bool {
	if len(pk) != MLDSA65PublicKeySize || len(sig) != MLDSA65SignatureSize {
		return false
	}
	return verifyMLDSA65(pk, msg, sig)
}

// VerifySLHDSASHA2128s reports whether sig is a valid SLH-DSA-SHA2-128s
// signature of msg under the public key pk.
func VerifySLHDSASHA2128s(pk, msg, sig []byte) bool {
	if len(pk) != SLHDSASHA2128sPublicKeySize || len(sig) != SLHDSASHA2128sSignatureSize {
		return false
	}
	key := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
	if err := key.UnmarshalBinary(pk); err != nil {
		return false
	}
	return slhdsa.Verify(&key, slhdsa.NewMessage(msg), sig, nil)
}
