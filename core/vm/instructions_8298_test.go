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
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/holiman/uint256"
)

// setCodeFrom runs SETCODEFROM for account executing code with codeHash,
// charging its dynamic gas first as the interpreter does.
func setCodeFrom(evm *EVM, account common.Address, codeHash common.Hash, source common.Address) (uint256.Int, uint64, error) {
	contract := NewContract(common.Address{}, account, new(uint256.Int), NewGasBudget(100_000, 0), nil)
	contract.SetCallCode(codeHash, nil)
	scope := &ScopeContext{Stack: newStackForTesting(), Memory: NewMemory(), Contract: contract}
	defer scope.Memory.Free()
	scope.Stack.push(new(uint256.Int).SetBytes(source.Bytes()))
	op := bogotaInstructionSet[SETCODEFROM]
	gas, err := op.dynamicGas(evm, contract, scope.Stack, scope.Memory, 0)
	if err != nil {
		return uint256.Int{}, 0, err
	}
	pc := uint64(0)
	if _, err := op.execute(&pc, evm, scope); err != nil {
		return uint256.Int{}, 0, err
	}
	return scope.Stack.pop(), gas.ExecutionGas, nil
}

func TestSetCodeFrom(t *testing.T) {
	evm, db := assertionTestEVM(t)
	account := common.HexToAddress("0xa11ce")
	migrator := common.HexToAddress("0x419")
	impl := common.HexToAddress("0x1e7")
	helper := common.HexToAddress("0x4e1")
	migratorCode := []byte{0x60, 0x01}
	implCode := []byte{0x60, 0x02}
	db.SetCode(migrator, migratorCode, tracing.CodeChangeUnspecified)
	db.SetCode(impl, implCode, tracing.CodeChangeUnspecified)
	db.SetCode(helper, []byte{0x60, 0x03}, tracing.CodeChangeUnspecified)
	db.SetCode(account, types.AddressToDelegation(migrator), tracing.CodeChangeAuthorization)
	migratorHash := crypto.Keccak256Hash(migratorCode)

	if _, _, err := setCodeFrom(evm, account, db.GetCodeHash(helper), impl); !errors.Is(err, errSetCodeFromNotOwnCode) {
		t.Fatalf("helper code: %v", err)
	}
	if res, gas, err := setCodeFrom(evm, account, migratorHash, common.HexToAddress("0xdead")); err != nil || !res.IsZero() || gas != 3000 {
		t.Fatalf("missing source: res %v, gas %d, err %v", res, gas, err)
	}
	created := common.HexToAddress("0xc0de")
	db.CreateAccount(created)
	db.CreateContract(created)
	db.SetCode(created, implCode, tracing.CodeChangeUnspecified)
	if res, _, err := setCodeFrom(evm, account, migratorHash, created); err != nil || !res.IsZero() {
		t.Fatalf("source created in tx: res %v, err %v", res, err)
	}
	if res, _, err := setCodeFrom(evm, account, migratorHash, account); err != nil || !res.IsZero() {
		t.Fatalf("delegated source: res %v, err %v", res, err)
	}
	if res, gas, err := setCodeFrom(evm, account, migratorHash, impl); err != nil || res.Uint64() != 1 || gas != 3000+100+9000 {
		t.Fatalf("adopt: res %v, gas %d, err %v", res, gas, err)
	}
	if !bytes.Equal(db.GetCode(account), implCode) {
		t.Fatalf("code not adopted: %x", db.GetCode(account))
	}
	// The account now holds regular code, so only that code is its own.
	if _, _, err := setCodeFrom(evm, account, migratorHash, impl); !errors.Is(err, errSetCodeFromNotOwnCode) {
		t.Fatalf("stale migrator code: %v", err)
	}
	if res, gas, err := setCodeFrom(evm, account, db.GetCodeHash(impl), impl); err != nil || res.Uint64() != 1 || gas != 100+100 {
		t.Fatalf("unchanged code: res %v, gas %d, err %v", res, gas, err)
	}

	evm.readOnly = true
	if _, _, err := setCodeFrom(evm, account, db.GetCodeHash(impl), impl); !errors.Is(err, ErrWriteProtection) {
		t.Fatalf("static context: %v", err)
	}
}
