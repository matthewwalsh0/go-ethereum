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
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/ethereum/go-ethereum/common"
)

// Experimental SLH-DSA-SHA2-128s (FIPS 205) verification precompile, using the
// pure (non-prehash) variant with an empty context string.
//
// Input:  pk (32 bytes) || msg (32 bytes) || sig (7856 bytes)
// Output: 32-byte 1 on success, empty otherwise.
const (
	slhdsaPublicKeySize   = 32
	slhdsaSignatureSize   = 7856
	slhdsaMessageSize     = 32
	slhdsaVerifyInputSize = slhdsaPublicKeySize + slhdsaMessageSize + slhdsaSignatureSize
	slhdsaVerifyGas       = 30000
)

// SLHDSAVerifyAddress is the address of the experimental SLH-DSA-SHA2-128s verifier.
var SLHDSAVerifyAddress = common.BytesToAddress([]byte{0x14})

type slhdsaVerify struct{}

func (c *slhdsaVerify) RequiredGas(input []byte) uint64 {
	return slhdsaVerifyGas
}

func (c *slhdsaVerify) Run(input []byte) ([]byte, error) {
	if len(input) != slhdsaVerifyInputSize {
		return nil, nil
	}
	pk := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
	if err := pk.UnmarshalBinary(input[:slhdsaPublicKeySize]); err != nil {
		return nil, nil
	}
	msg := input[slhdsaPublicKeySize : slhdsaPublicKeySize+slhdsaMessageSize]
	sig := input[slhdsaPublicKeySize+slhdsaMessageSize:]
	if !slhdsa.Verify(&pk, slhdsa.NewMessage(msg), sig, nil) {
		return nil, nil
	}
	return true32Byte, nil
}

func (c *slhdsaVerify) Name() string {
	return "SLHDSAVERIFY"
}
