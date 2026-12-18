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
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

var (
	// mockVerifierAccept returns the ERC-7913 verify magic value for any input.
	mockVerifierAccept = common.FromHex("0x63024ad31860e01b5f5260205ff3")
	mockVerifierAddr   = common.HexToAddress("0xc0")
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
		SenderAuth: append(sender.Bytes(), 0x00, 0x01, 0xff),
	}
}

// leanSender returns the sender's account with one lean-account signer of
// the mock verifier and the 1-byte key 0x11 in its storage.
func leanSender(storage map[common.Hash]common.Hash) types.Account {
	base := new(big.Int).SetBytes(crypto.Keccak256(BaseSignerStorage.Bytes()))
	all := map[common.Hash]common.Hash{
		BaseSignerStorage:                             common.BigToHash(common.Big1),
		common.BigToHash(base):                        common.BytesToHash(mockVerifierAddr.Bytes()),
		common.BigToHash(base.Add(base, common.Big1)): {0: 0x11, 31: 2},
	}
	for k, v := range storage {
		all[k] = v
	}
	return types.Account{Balance: big.NewInt(1e18), Storage: all}
}

// TestPQBaseTxPhases checks that the phases of a Base Transaction run in
// order, that a failing phase is reverted and stops execution, and that the
// nonce is consumed.
func TestPQBaseTxPhases(t *testing.T) {
	a := common.HexToAddress("0xa0")
	r := common.HexToAddress("0xb0")
	sdb := mkState(senderAlloc(types.GenesisAlloc{
		senderAddr:       leanSender(nil),
		mockVerifierAddr: {Code: mockVerifierAccept},
		r:                {Code: revertingCode},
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

// TestPQBaseTxAuthRejected checks that a verifier rejection, a malformed
// signature list, an account without signers and an unknown authenticator
// invalidate the transaction.
func TestPQBaseTxAuthRejected(t *testing.T) {
	a := common.HexToAddress("0xa0")
	for name, tc := range map[string]struct {
		alloc types.GenesisAlloc
		auth  []byte
	}{
		"verifier reverts": {types.GenesisAlloc{senderAddr: leanSender(nil), mockVerifierAddr: {Code: revertingCode}}, nil},
		"trailing bytes":   {types.GenesisAlloc{senderAddr: leanSender(nil), mockVerifierAddr: {Code: mockVerifierAccept}}, append(senderAddr.Bytes(), 0x00, 0x01, 0xff, 0x00)},
		"short signature":  {types.GenesisAlloc{senderAddr: leanSender(nil), mockVerifierAddr: {Code: mockVerifierAccept}}, append(senderAddr.Bytes(), 0x00, 0x02, 0xff)},
		"no signers":       {types.GenesisAlloc{mockVerifierAddr: {Code: mockVerifierAccept}}, nil},
		"other account":    {types.GenesisAlloc{senderAddr: leanSender(nil), mockVerifierAddr: {Code: mockVerifierAccept}}, append(a.Bytes(), 0x00, 0x01, 0xff)},
		"wrong k1 signer":  {types.GenesisAlloc{}, append(BaseK1Authenticator.Bytes(), make([]byte, 65)...)},
	} {
		sdb := mkState(senderAlloc(tc.alloc))
		btx := baseTx([][]types.BaseCall{{{To: &a, Value: uint256.NewInt(5)}}})
		if tc.auth != nil {
			btx.SenderAuth = tc.auth
		}
		if _, err := applyPQBase(t, sdb, types.NewTx(btx), 0); !errors.Is(err, ErrBaseTxAuth) {
			t.Fatalf("%s: err = %v, want %v", name, err, ErrBaseTxAuth)
		}
	}
}

// TestPQBaseTxK1Auth checks the native secp256k1 authenticator, rejected once
// the sender's ECDSA key is disabled.
func TestPQBaseTxK1Auth(t *testing.T) {
	a := common.HexToAddress("0xa0")
	cfg := pqBaseConfig()
	sign := func() *types.Transaction {
		btx := baseTx([][]types.BaseCall{{{To: &a, Value: uint256.NewInt(5)}}})
		sig, err := crypto.Sign(btx.SigningHash(cfg.ChainID).Bytes(), senderKey)
		if err != nil {
			t.Fatal(err)
		}
		sig[64] += 27
		btx.SenderAuth = append(BaseK1Authenticator.Bytes(), sig...)
		return types.NewTx(btx)
	}
	sdb := mkState(senderAlloc(nil))
	if _, err := applyPQBase(t, sdb, sign(), 0); err != nil {
		t.Fatalf("k1: %v", err)
	}
	disabled := leanSender(map[common.Hash]common.Hash{BasePQStorage: common.BigToHash(common.Big1)})
	disabled.Code = append(common.CopyBytes(types.EIP7702DelegationPrefix), BasePQLeanDeleGator.Bytes()...)
	sdb = mkState(senderAlloc(types.GenesisAlloc{senderAddr: disabled}))
	if _, err := applyPQBase(t, sdb, sign(), 0); !errors.Is(err, ErrBaseECDSADisabled) {
		t.Fatalf("err = %v, want %v", err, ErrBaseECDSADisabled)
	}
}

// TestPQBaseSigners checks the decoding of a long-form signer key.
func TestPQBaseSigners(t *testing.T) {
	key := crypto.Keccak256([]byte("key"))
	base := new(big.Int).SetBytes(crypto.Keccak256(BaseSignerStorage.Bytes()))
	keySlot := common.BigToHash(new(big.Int).Add(base, common.Big1))
	sdb := mkState(types.GenesisAlloc{senderAddr: {Balance: common.Big1, Storage: map[common.Hash]common.Hash{
		BaseSignerStorage:                     common.BigToHash(common.Big1),
		common.BigToHash(base):                common.BytesToHash(mockVerifierAddr.Bytes()),
		keySlot:                               common.BigToHash(big.NewInt(65)),
		crypto.Keccak256Hash(keySlot.Bytes()): common.BytesToHash(key),
	}}})
	signers := BaseSigners(sdb, senderAddr)
	if len(signers) != 1 || signers[0].Verifier != mockVerifierAddr || !bytes.Equal(signers[0].Key, key) {
		t.Fatalf("signers = %+v", signers)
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

// TestPQBaseECDSARevoked checks that a PQLeanDeleGator delegation with the
// ECDSA-disabled flag can't send a transaction, while simulations are not
// restricted, and that the flag of another delegation is ignored.
func TestPQBaseECDSARevoked(t *testing.T) {
	a := common.HexToAddress("0xa0")
	disabled := leanSender(map[common.Hash]common.Hash{BasePQStorage: common.BigToHash(common.Big1)})
	disabled.Code = append(common.CopyBytes(types.EIP7702DelegationPrefix), BasePQLeanDeleGator.Bytes()...)
	other := disabled
	other.Code = append(common.CopyBytes(types.EIP7702DelegationPrefix), a.Bytes()...)
	if BaseECDSARevoked(mkState(types.GenesisAlloc{senderAddr: other}), senderAddr) {
		t.Fatal("flag of another delegation honoured")
	}
	sdb := mkState(senderAlloc(types.GenesisAlloc{senderAddr: disabled}))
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
