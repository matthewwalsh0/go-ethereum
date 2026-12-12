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
package core

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"math/big"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/core/vm/program"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// TestFramePQVerifiers runs frame transactions authorized by the PoC
// ML-DSA-44 and SLH-DSA-SHA2-128s protocol verifiers: a proof frame proves
// the post-quantum key signed the canonical signature hash, and the sender's
// VERIFY code approves if HASCLAIM finds that claim.
func TestFramePQVerifiers(t *testing.T) {
	mlsk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	mlpk := mlsk.PublicKey().Bytes()
	slpub, slpriv, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
	if err != nil {
		t.Fatal(err)
	}
	slpk, _ := slpub.MarshalBinary()

	for _, tc := range []struct {
		name      string
		verifier  common.Address
		gas       uint64
		key       []byte
		proofSize int
		// sign returns the proof of the given message.
		sign func(msg []byte) []byte
	}{
		{
			name: "ML-DSA-44", verifier: params.MLDSA44VerifierAddress, gas: params.MLDSA44VerifierGas,
			key: crypto.Keccak256(mlpk), proofSize: 1312 + 2420,
			sign: func(msg []byte) []byte {
				sig, err := mlsk.Sign(nil, msg, nil)
				if err != nil {
					t.Fatal(err)
				}
				return append(bytes.Clone(mlpk), sig...)
			},
		},
		{
			name: "SLH-DSA-SHA2-128s", verifier: params.SLHDSASHA2128sVerifierAddress, gas: params.SLHDSASHA2128sVerifierGas,
			key: slpk, proofSize: 7856,
			sign: func(msg []byte) []byte {
				sig, err := slhdsa.SignDeterministic(&slpriv, slhdsa.NewMessage(msg), nil)
				if err != nil {
					t.Fatal(err)
				}
				return sig
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifier := tc.verifier
			data := make([]byte, params.FrameTxClaimLength+tc.proofSize)
			copy(data, tc.key)
			ftx := &types.FrameTx{
				ChainID: uint256.MustFromBig(cfg8037.ChainID), Sender: senderAddr,
				Frames: []types.Frame{
					{Mode: types.ModeProof, Target: &verifier, GasLimits: types.Limits{Execution: params.WarmAccountAccessAmsterdam + tc.gas}, Value: new(uint256.Int), Data: data},
					prefixVerifyFrame(),
				},
			}
			maxGas, err := types.FrameTxMaxGas(ftx.Frames, ftx.Sender)
			if err != nil {
				t.Fatal(err)
			}
			ftx.Fees = types.Fees{MaxFee: new(uint256.Int).Mul(uint256.NewInt(10), uint256.NewInt(maxGas)), MaxPriorityFeePerGas: uint256.NewInt(2)}
			signer := types.NewBogotaSigner(cfg8037.ChainID)
			sigHash := signer.Hash(types.NewTx(ftx))
			copy(ftx.Frames[0].Data[params.FrameTxClaimLength:], tc.sign(sigHash[:]))

			// Approve both scopes iff HASCLAIM(verifier, key, sig_hash).
			code := program.New().Push(8).Op(vm.TXPARAM).Push(tc.key).Push(verifier.Bytes()).Op(vm.HASCLAIM)
			code.Push(3).Op(vm.MUL).Push(0).Push(0).Op(vm.APPROVE)
			alloc := senderAlloc(types.GenesisAlloc{senderAddr: {Balance: big.NewInt(1e18), Code: code.Bytes()}})

			tx := types.NewTx(ftx)
			evm := prefixTestEVM(mkState(alloc), 5, 0)
			result, err := ApplyMessage(evm, prefixTestMessage(t, evm, tx), nil)
			if err != nil {
				t.Fatalf("valid proof: %v", err)
			}
			if result.FramePayer == nil || *result.FramePayer != senderAddr {
				t.Fatalf("valid proof: payer %v", result.FramePayer)
			}
			if got := result.FrameReceipts[0].GasUsed; got != params.WarmAccountAccessAmsterdam+tc.gas {
				t.Fatalf("proof frame gas used %d, want its full limit", got)
			}

			// A tampered proof leaves the transaction invalid.
			bad := withFrames(ftx)
			bad.Frames[0].Data[len(bad.Frames[0].Data)-1] ^= 0xff
			evm = prefixTestEVM(mkState(alloc), 5, 0)
			if _, err := ApplyMessage(evm, prefixTestMessage(t, evm, types.NewTx(bad)), nil); !errors.Is(err, ErrFrameTxInvalidExecution) {
				t.Fatalf("tampered proof: got %v, want invalid execution", err)
			}

			// A frame budget one gas short of the verifier fails its claim.
			short := withFrames(ftx)
			short.Frames[0].GasLimits.Execution--
			evm = prefixTestEVM(mkState(alloc), 5, 0)
			if _, err := ApplyMessage(evm, prefixTestMessage(t, evm, types.NewTx(short)), nil); !errors.Is(err, ErrFrameTxInvalidExecution) {
				t.Fatalf("short budget: got %v, want invalid execution", err)
			}
		})
	}
}

// withFrames returns a shallow copy of ftx with deep-copied frames.
func withFrames(ftx *types.FrameTx) *types.FrameTx {
	cpy := *ftx
	cpy.Frames = make([]types.Frame, len(ftx.Frames))
	for i, f := range ftx.Frames {
		f.Data = bytes.Clone(f.Data)
		cpy.Frames[i] = f
	}
	return &cpy
}
