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
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
)

func TestEcrecoverAccountCodeRestriction(t *testing.T) {
	key, _ := crypto.GenerateKey()
	signer := crypto.PubkeyToAddress(key.PublicKey)
	hash := crypto.Keccak256([]byte("permit"))
	sig, err := crypto.Sign(hash, key)
	if err != nil {
		t.Fatal(err)
	}
	input := make([]byte, 128)
	copy(input, hash)
	input[63] = sig[64] + 27
	copy(input[64:], sig[:64])

	delegate := common.HexToAddress("0xde1e")
	bogota := params.Rules{IsBogota: true}
	ecrec := allPrecompiles[common.BytesToAddress([]byte{1})]

	for _, tt := range []struct {
		name  string
		code  []byte
		rules params.Rules
		warm  bool
		want  bool
		gas   uint64
	}{
		{name: "empty code", want: true, rules: bogota, gas: 6100},
		{name: "warm", warm: true, want: true, rules: bogota, gas: 3200},
		{name: "7702 delegation", code: types.AddressToDelegation(delegate), want: true, rules: bogota, gas: 6100},
		{name: "7851 ecdsa disabled", code: types.AddressToECDSADisabledDelegation(delegate), want: false, rules: bogota, gas: 6100},
		{name: "contract code", code: []byte{0x60, 0x00}, want: false, rules: bogota, gas: 6100},
		{name: "pre-bogota", code: types.AddressToECDSADisabledDelegation(delegate), want: true, rules: params.Rules{}, gas: 3000},
	} {
		t.Run(tt.name, func(t *testing.T) {
			db, _ := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
			if tt.code != nil {
				db.SetCode(signer, tt.code, tracing.CodeChangeUnspecified)
			}
			if tt.warm {
				db.AddAddressToAccessList(signer)
			}
			out, remaining, err := RunPrecompiledContract(db, ecrec, common.BytesToAddress([]byte{1}), input, NewGasBudget(10_000, 0), nil, tt.rules, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(out) == 32 && common.BytesToAddress(out) == signer; got != tt.want {
				t.Fatalf("returned signer %v, want %v (out %x)", got, tt.want, out)
			}
			if used := 10_000 - remaining.ExecutionGas; used != tt.gas {
				t.Fatalf("gas used %d, want %d", used, tt.gas)
			}
			if tt.rules.IsBogota && !db.AddressInAccessList(signer) {
				t.Fatal("recovered address not warmed")
			}
		})
	}

	db, _ := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if _, _, err := RunPrecompiledContract(db, ecrec, common.BytesToAddress([]byte{1}), input, NewGasBudget(4000, 0), nil, bogota, nil); err != ErrOutOfGas {
		t.Fatalf("code check without gas: %v", err)
	}
}
