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
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

var (
	// mockKeystoreAccept returns actorId 1 and scope 0 for any input.
	mockKeystoreAccept = common.FromHex("0x600160005260406000f3")
	// mockKeystoreReject reverts on any input.
	mockKeystoreReject = common.FromHex("0x60006000fd")
	// revertingCode reverts on any call.
	revertingCode = common.FromHex("0x60006000fd")
)

func pqBaseConfig() *params.ChainConfig {
	cfg := *cfg8037
	cfg.PQMode = params.PQModeBase
	return &cfg
}

func applyPQBase(t *testing.T, sdb *state.StateDB, tx *types.Transaction, time uint64) (*ExecutionResult, error) {
	t.Helper()
	cfg := pqBaseConfig()
	evm := amsterdamCoreEVM(sdb)
	evm = vm.NewEVM(evm.Context, sdb, cfg, evm.Config)
	evm.Context.Time = time
	msg, err := TransactionToMessage(tx, types.LatestSigner(cfg), evm.Context.BaseFee)
	if err != nil {
		t.Fatalf("to message: %v", err)
	}
	evm.SetTxContext(NewEVMTxContext(msg))
	return newStateTransition(evm, msg, NewGasPool(evm.Context.GasLimit)).execute()
}

func baseTx(calls [][]types.BaseCall) *types.BaseTx {
	sender := senderAddr
	return &types.BaseTx{
		ChainID:    pqBaseConfig().ChainID,
		Sender:     &sender,
		NonceKey:   new(uint256.Int),
		GasTipCap:  new(big.Int),
		GasFeeCap:  new(big.Int),
		Gas:        1_000_000,
		Calls:      calls,
		SenderAuth: append(common.Address{19: 0xaa}.Bytes(), make([]byte, 8)...),
	}
}

// TestPQBaseTxPhases checks that the phases of a Base Transaction run in
// order, that a failing phase is reverted and stops execution, and that the
// nonce is consumed.
func TestPQBaseTxPhases(t *testing.T) {
	a := common.HexToAddress("0xa0")
	r := common.HexToAddress("0xb0")
	sdb := mkState(senderAlloc(types.GenesisAlloc{
		BaseKeystoreAddress: {Code: mockKeystoreAccept},
		r:                   {Code: revertingCode},
	}))
	tx := types.NewTx(baseTx([][]types.BaseCall{
		{{To: &a, Value: uint256.NewInt(5)}},
		{{To: &a, Value: uint256.NewInt(7)}, {To: &r}},
	}))
	res, err := applyPQBase(t, sdb, tx, 0)
	if err != nil {
		t.Fatalf("consensus error: %v", err)
	}
	if res.Err == nil {
		t.Fatal("expected the second phase to fail")
	}
	if got := sdb.GetBalance(a).Uint64(); got != 5 {
		t.Fatalf("recipient balance = %d, want 5", got)
	}
	if got := sdb.GetNonce(senderAddr); got != 1 {
		t.Fatalf("nonce = %d, want 1", got)
	}
	if min := BaseTxStaticIntrinsicGas(tx.BaseTxData(), senderAddr); res.UsedGas <= min {
		t.Fatalf("gas used %d not above static intrinsic %d", res.UsedGas, min)
	}
}

// TestPQBaseTxAuthRejected checks that a Keystore rejection invalidates the
// transaction.
func TestPQBaseTxAuthRejected(t *testing.T) {
	a := common.HexToAddress("0xa0")
	sdb := mkState(senderAlloc(types.GenesisAlloc{BaseKeystoreAddress: {Code: mockKeystoreReject}}))
	tx := types.NewTx(baseTx([][]types.BaseCall{{{To: &a, Value: uint256.NewInt(5)}}}))
	if _, err := applyPQBase(t, sdb, tx, 0); !errors.Is(err, ErrBaseTxAuth) {
		t.Fatalf("err = %v, want %v", err, ErrBaseTxAuth)
	}
}

// TestPQBaseTxWindow checks the validity window in seconds and milliseconds.
func TestPQBaseTxWindow(t *testing.T) {
	btx := &types.BaseTx{ValidAfter: 100, ValidBefore: 200}
	for _, tc := range []struct {
		time uint64
		want error
	}{{99, ErrBaseTxNotYetValid}, {100, nil}, {199, nil}, {200, ErrBaseTxExpired}} {
		if err := CheckBaseTxWindow(btx, tc.time); err != tc.want {
			t.Fatalf("time %d: err = %v, want %v", tc.time, err, tc.want)
		}
	}
	btx = &types.BaseTx{ValidBefore: 200_000_000_500}
	if err := CheckBaseTxWindow(btx, 200_000_000); err != nil {
		t.Fatalf("millisecond bound: %v", err)
	}
	if err := CheckBaseTxWindow(btx, 200_000_001); err != ErrBaseTxExpired {
		t.Fatalf("millisecond bound: err = %v", err)
	}
}

// TestPQBaseECDSARevoked checks that a Keystore-revoked ECDSA key can't send
// a transaction, while simulations are not restricted.
func TestPQBaseECDSARevoked(t *testing.T) {
	a := common.HexToAddress("0xa0")
	var flags common.Hash
	flags[15] = 0x01
	sdb := mkState(senderAlloc(types.GenesisAlloc{
		BaseKeystoreAddress: {Code: mockKeystoreAccept, Storage: map[common.Hash]common.Hash{
			BaseKeystoreAccountStateSlot(senderAddr): flags,
		}},
	}))
	cfg := pqBaseConfig()
	tx := types.MustSignNewTx(senderKey, types.LatestSigner(cfg), &types.DynamicFeeTx{
		ChainID: cfg.ChainID, To: &a, Gas: 100_000, GasFeeCap: new(big.Int), GasTipCap: new(big.Int),
	})
	if _, err := applyPQBase(t, sdb, tx, 0); !errors.Is(err, ErrBaseECDSADisabled) {
		t.Fatalf("err = %v, want %v", err, ErrBaseECDSADisabled)
	}
	evm := vm.NewEVM(amsterdamCoreEVM(sdb).Context, sdb, cfg, vm.Config{NoBaseFee: true})
	msg, _ := TransactionToMessage(tx, types.LatestSigner(cfg), nil)
	msg.TxHash = common.Hash{}
	evm.SetTxContext(NewEVMTxContext(msg))
	if _, err := newStateTransition(evm, msg, NewGasPool(evm.Context.GasLimit)).execute(); err != nil {
		t.Fatalf("simulation: %v", err)
	}
}
