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
)

var errSetSelfDelegateNotDelegated = errors.New("SETSELFDELEGATE: authority is not delegated")

// opSetSelfDelegate implements EIP-7851 SETSELFDELEGATE: the current
// execution-context account (which must hold a delegation indicator) is
// re-delegated with the ECDSA-disabled prefix 0xef0101.
//
// Experimental deviation: the indicator is written immediately through the
// journaled StateDB rather than deferred to the end of the top-level frame.
// Reverts still roll it back.
func opSetSelfDelegate(pc *uint64, evm *EVM, scope *ScopeContext) ([]byte, error) {
	if evm.readOnly {
		return nil, ErrWriteProtection
	}
	authority := scope.Contract.Address()
	if _, ok := types.ParseDelegation(evm.StateDB.GetCode(authority)); !ok {
		return nil, errSetSelfDelegateNotDelegated
	}
	arg := scope.Stack.peek()
	delegate := common.Address(arg.Bytes20())
	if delegate == (common.Address{}) {
		arg.Clear()
		return nil, nil
	}
	evm.StateDB.SetCode(authority, types.AddressToECDSADisabledDelegation(delegate), tracing.CodeChangeAuthorization)
	arg.SetOne()
	return nil, nil
}
