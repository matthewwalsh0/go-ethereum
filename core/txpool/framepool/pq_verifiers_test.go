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
package framepool

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
)

// TestVerifyPQProtocolClaims checks that the stateless admission check
// evaluates the PoC ML-DSA-44 and SLH-DSA-SHA2-128s protocol verifiers.
func TestVerifyPQProtocolClaims(t *testing.T) {
	var (
		sender  = common.HexToAddress("0x1234")
		sigHash = common.Hash{0x51}
		rules   = params.Rules{IsBogota: true}
	)
	mlsk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	mlpk := mlsk.PublicKey().Bytes()
	mlsig, err := mlsk.Sign(nil, sigHash[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	slpub, slpriv, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
	if err != nil {
		t.Fatal(err)
	}
	slpk, _ := slpub.MarshalBinary()
	slsig, err := slhdsa.SignDeterministic(&slpriv, slhdsa.NewMessage(sigHash[:]), nil)
	if err != nil {
		t.Fatal(err)
	}
	proofFrame := func(verifier common.Address, gas uint64, key, proof []byte) types.Frame {
		// A zero msg resolves to the signature hash.
		data := bytes.Join([][]byte{key, make([]byte, 32), proof}, nil)
		return types.Frame{Mode: types.ModeProof, Target: &verifier, GasLimits: types.Limits{Execution: params.WarmAccountAccessAmsterdam + gas}, Data: data}
	}
	ml := proofFrame(params.MLDSA44VerifierAddress, params.MLDSA44VerifierGas, crypto.Keccak256(mlpk), append(bytes.Clone(mlpk), mlsig...))
	sl := proofFrame(params.SLHDSASHA2128sVerifierAddress, params.SLHDSASHA2128sVerifierGas, slpk, slsig)
	if err := verifyProtocolClaims([]types.Frame{ml, sl}, sender, sigHash, rules); err != nil {
		t.Fatalf("valid claims rejected: %v", err)
	}
	for name, frame := range map[string]types.Frame{"ML-DSA-44": ml, "SLH-DSA-SHA2-128s": sl} {
		bad := frame
		bad.Data = bytes.Clone(frame.Data)
		bad.Data[len(bad.Data)-1] ^= 0xff
		if err := verifyProtocolClaims([]types.Frame{bad}, sender, sigHash, rules); err == nil {
			t.Errorf("%s: tampered proof accepted", name)
		}
		short := frame
		short.GasLimits.Execution--
		if err := verifyProtocolClaims([]types.Frame{short}, sender, sigHash, rules); err == nil {
			t.Errorf("%s: budget below verifier gas accepted", name)
		}
	}
}
