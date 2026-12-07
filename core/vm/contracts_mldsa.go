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
	"crypto/mldsa"

	"github.com/ethereum/go-ethereum/common"
)

// Experimental ML-DSA-44 (FIPS 204) verification precompile, modelled on the
// VERIFY_MLDSA precompile of EIP-8051 but taking the standard compact public
// key encoding instead of the expanded one.
//
// Input:  pk (1312 bytes) || msg (32 bytes) || sig (2420 bytes)
// Output: 32-byte 1 on success, empty otherwise.
const (
	mldsa44PublicKeySize = 1312
	mldsa44SignatureSize = 2420
	mldsaMessageSize     = 32
	mldsaVerifyInputSize = mldsa44PublicKeySize + mldsaMessageSize + mldsa44SignatureSize
	mldsaVerifyGas       = 4500
)

// MLDSAVerifyAddress is the address of the experimental ML-DSA-44 verifier.
var MLDSAVerifyAddress = common.BytesToAddress([]byte{0x12})

type mldsaVerify struct{}

func (c *mldsaVerify) RequiredGas(input []byte) uint64 {
	return mldsaVerifyGas
}

func (c *mldsaVerify) Run(input []byte) ([]byte, error) {
	if len(input) != mldsaVerifyInputSize {
		return nil, nil
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), input[:mldsa44PublicKeySize])
	if err != nil {
		return nil, nil
	}
	msg := input[mldsa44PublicKeySize : mldsa44PublicKeySize+mldsaMessageSize]
	sig := input[mldsa44PublicKeySize+mldsaMessageSize:]
	if err := mldsa.Verify(pk, msg, sig, nil); err != nil {
		return nil, nil
	}
	return true32Byte, nil
}

func (c *mldsaVerify) Name() string {
	return "MLDSAVERIFY"
}
