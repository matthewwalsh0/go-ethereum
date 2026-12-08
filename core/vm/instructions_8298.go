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
	"errors"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
)

var (
	errSetCodeFromNotOwnCode     = errors.New("SETCODEFROM: frame does not execute the account's own code")
	errSetCodeFromSystemContract = errors.New("SETCODEFROM: current account is a system contract")
)

// opSetCodeFrom implements EIP-8298 SETCODEFROM: the current account adopts
// the code hash of an existing deployed contract.
//
// Experimental deviations: the code is written immediately through the
// journaled StateDB rather than deferred to the end of the top-level frame
// (reverts still roll it back), creation frames are not supported, and BAL
// code-hash entries are not recorded.
func opSetCodeFrom(pc *uint64, evm *EVM, scope *ScopeContext) ([]byte, error) {
	arg := scope.Stack.peek()
	source := common.Address(arg.Bytes20())
	if !setCodeFromSourceValid(evm, source) {
		arg.Clear()
		return nil, nil
	}
	current := scope.Contract.Address()
	if evm.StateDB.GetCodeHash(source) != evm.StateDB.GetCodeHash(current) {
		evm.StateDB.SetCode(current, evm.StateDB.GetCode(source), tracing.CodeChangeUnspecified)
	}
	arg.SetOne()
	return nil, nil
}

// gasSetCodeFrom applies the EIP-8298 halts, which precede any gas charge,
// then charges the source access and, for a valid source, the account write.
func gasSetCodeFrom(evm *EVM, contract *Contract, stack *Stack, mem *Memory, memorySize uint64) (GasCosts, error) {
	if evm.readOnly {
		return GasCosts{}, ErrWriteProtection
	}
	current := contract.Address()
	if contract.Caller() == params.SystemAddress {
		return GasCosts{}, errSetCodeFromSystemContract
	}
	if !executesOwnCode(evm, contract) {
		return GasCosts{}, errSetCodeFromNotOwnCode
	}
	source := common.Address(stack.peek().Bytes20())
	gas := params.WarmAccountAccessAmsterdam
	if !evm.StateDB.AddressInAccessList(source) {
		evm.StateDB.AddAddressToAccessList(source)
		gas = params.ColdAccountAccessAmsterdam
	}
	if !setCodeFromSourceValid(evm, source) {
		return GasCosts{ExecutionGas: gas}, nil
	}
	gas += params.WarmAccountAccessAmsterdam
	if evm.StateDB.GetCodeHash(source) != evm.StateDB.GetCodeHash(current) {
		gas += params.AccountWriteAmsterdam
	}
	return GasCosts{ExecutionGas: gas}, nil
}

// executesOwnCode reports whether the frame runs the current account's own
// code: its regular code, or the code its delegation indicator names.
func executesOwnCode(evm *EVM, contract *Contract) bool {
	if contract.IsDeployment {
		return false
	}
	code := evm.StateDB.GetCode(contract.Address())
	if target, ok := types.ParseDelegation(code); ok {
		return contract.CodeHash == evm.StateDB.GetCodeHash(target)
	}
	if len(code) == 0 {
		return false
	}
	return contract.CodeHash == evm.StateDB.GetCodeHash(contract.Address())
}

// setCodeFromSourceValid reports whether source holds regular deployed code
// that was not created in the current transaction.
func setCodeFromSourceValid(evm *EVM, source common.Address) bool {
	if !evm.StateDB.Exist(source) || evm.StateDB.GetCodeHash(source) == types.EmptyCodeHash {
		return false
	}
	code := evm.StateDB.GetCode(source)
	if len(code) == 0 || code[0] == 0xef {
		return false
	}
	return !evm.StateDB.IsNewContract(source)
}
