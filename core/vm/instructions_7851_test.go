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
	"errors"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/holiman/uint256"
)

func setSelfDelegate(evm *EVM, authority, delegate common.Address) (uint256.Int, error) {
	contract := NewContract(common.Address{}, authority, new(uint256.Int), NewGasBudget(100_000, 0), nil)
	scope := &ScopeContext{Stack: newStackForTesting(), Memory: NewMemory(), Contract: contract}
	defer scope.Memory.Free()
	scope.Stack.push(new(uint256.Int).SetBytes(delegate.Bytes()))
	pc := uint64(0)
	_, err := bogotaInstructionSet[SETSELFDELEGATE].execute(&pc, evm, scope)
	var result uint256.Int
	if scope.Stack.len() != 0 {
		result = scope.Stack.pop()
	}
	return result, err
}

func TestSetSelfDelegate(t *testing.T) {
	evm, db := assertionTestEVM(t)
	authority := common.HexToAddress("0xa11ce")
	delegate := common.HexToAddress("0xde1e")
	next := common.HexToAddress("0xde2e")

	if _, err := setSelfDelegate(evm, authority, delegate); !errors.Is(err, errSetSelfDelegateNotDelegated) {
		t.Fatalf("undelegated authority: %v", err)
	}
	db.SetCode(authority, []byte{0x60, 0x00}, tracing.CodeChangeUnspecified)
	if _, err := setSelfDelegate(evm, authority, delegate); !errors.Is(err, errSetSelfDelegateNotDelegated) {
		t.Fatalf("contract authority: %v", err)
	}
	db.SetCode(authority, types.AddressToDelegation(delegate), tracing.CodeChangeAuthorization)

	if res, err := setSelfDelegate(evm, authority, common.Address{}); err != nil || !res.IsZero() {
		t.Fatalf("zero delegate: res %v, err %v", res, err)
	}
	if !bytes.Equal(db.GetCode(authority), types.AddressToDelegation(delegate)) {
		t.Fatal("zero delegate changed code")
	}
	if res, err := setSelfDelegate(evm, authority, delegate); err != nil || res.Uint64() != 1 {
		t.Fatalf("disable: res %v, err %v", res, err)
	}
	if !types.IsECDSADisabledDelegation(db.GetCode(authority)) {
		t.Fatalf("code not ECDSA-disabled: %x", db.GetCode(authority))
	}
	if res, err := setSelfDelegate(evm, authority, next); err != nil || res.Uint64() != 1 {
		t.Fatalf("redelegate: res %v, err %v", res, err)
	}
	if !bytes.Equal(db.GetCode(authority), types.AddressToECDSADisabledDelegation(next)) {
		t.Fatalf("redelegate code: %x", db.GetCode(authority))
	}

	evm.readOnly = true
	if _, err := setSelfDelegate(evm, authority, delegate); !errors.Is(err, ErrWriteProtection) {
		t.Fatalf("static context: %v", err)
	}
}
