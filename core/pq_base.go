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
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// Base Transaction (type 0x79) emulation of the "base" PQ mode.
//
// Intrinsic gas schedule of the supported subset (no payer, nonce key 0, no
// account changes):
//
//	intrinsic = 12000                                  AA_BASE_COST
//	          + 4/16 per zero/non-zero byte of rlp(account_changes) ||
//	            rlp(calls) || rlp(metadata)              tx_payload_cost
//	          + 2600 if the first call targets another
//	            account than the sender                 first_call_cost
//	          + 6000 per call with value > 0 and
//	            to != sender                             value_transfer_cost
//	          + sender_auth_cost
//
// sender_auth is authenticator (20 bytes) || data. The native secp256k1
// authenticator address(1) takes a 65-byte r || s || v signature by the
// sender, valid while the sender's ECDSA key is enabled; it costs 5100. The
// sender itself as authenticator takes lean-account signatures of the
// signers in the sender's own storage (PQLeanDeleGator): uint16_be(len) ||
// signature per signer, each checked by an ERC-7913 verify STATICCALL to the
// signer's verifier. It costs the gas those calls used plus 2100.
const (
	BaseTxBaseCost          = 12000
	BaseTxFirstCallCost     = 2600
	BaseTxValueTransferCost = 6000
	BaseTxK1AuthCost        = 5100
	BaseTxAuthOverhead      = 2100

	// BaseTxAuthGasCap bounds the verifier STATICCALLs of one sender_auth.
	BaseTxAuthGasCap = 500_000

	// baseTxMillisThreshold separates validity window values in seconds
	// from values in milliseconds.
	baseTxMillisThreshold = 100_000_000_000
)

var (
	// BasePQLeanDeleGator is the PQLeanDeleGator implementation whose
	// EIP-7702 delegations can disable their ECDSA key with a storage flag.
	BasePQLeanDeleGator = common.HexToAddress("0xF6f5efD8D5926f82E3fB06bC51fdAF621B4A8746")

	// BaseK1Authenticator is the native secp256k1 authenticator selector.
	BaseK1Authenticator = common.BytesToAddress([]byte{0x01})

	// BaseSignerStorage is lean-account's ERC-7201 signer list slot.
	BaseSignerStorage = common.HexToHash("0x5c08e982f7811d8b28e0836222868ad6f68ac86c2eb628c4952fc30085a29b00")

	// BasePQStorage is PQLeanDeleGator's ECDSA-disabled flag slot.
	BasePQStorage = common.HexToHash("0x4f78e5d2813b6e0134fb50b7b3036b6384c6de0f887df3006583a1f8dad8ba00")

	// verify(bytes,bytes32,bytes) of ERC-7913, also its magic value.
	baseVerifySelector = crypto.Keccak256([]byte("verify(bytes,bytes32,bytes)"))[:4]

	ErrBaseTxAuth         = errors.New("base tx: sender authentication failed")
	ErrBaseTxNotYetValid  = errors.New("base tx: not yet valid")
	ErrBaseTxExpired      = errors.New("base tx: expired")
	ErrBaseTxNotSupported = errors.New("base tx: not supported on this chain")
	ErrBaseECDSADisabled  = errors.New("ECDSA transactions are disabled for this account")
)

// BaseSigner is a lean-account signer: an ERC-7913 verifier and its key.
type BaseSigner struct {
	Verifier common.Address
	Key      []byte
}

// BaseSigners reads the lean-account signer list from an account's storage.
func BaseSigners(db vm.StateDB, account common.Address) []BaseSigner {
	n := db.GetState(account, BaseSignerStorage).Big()
	if !n.IsUint64() || n.Uint64() > 16 {
		return nil
	}
	base := new(big.Int).SetBytes(crypto.Keccak256(BaseSignerStorage.Bytes()))
	signers := make([]BaseSigner, n.Uint64())
	for i := range signers {
		slot := new(big.Int).Add(base, big.NewInt(int64(2*i)))
		signers[i].Verifier = common.BytesToAddress(db.GetState(account, common.BigToHash(slot)).Bytes())
		signers[i].Key = baseReadBytes(db, account, common.BigToHash(slot.Add(slot, common.Big1)))
	}
	return signers
}

// baseReadBytes decodes a Solidity storage `bytes` value.
func baseReadBytes(db vm.StateDB, account common.Address, slot common.Hash) []byte {
	word := db.GetState(account, slot)
	if word[31]&1 == 0 {
		size := int(word[31] / 2)
		return common.CopyBytes(word[:size])
	}
	length := word.Big()
	length.Sub(length, common.Big1).Rsh(length, 1)
	if !length.IsUint64() || length.Uint64() > 4096 {
		return nil
	}
	size := int(length.Uint64())
	out := make([]byte, 0, size)
	data := new(big.Int).SetBytes(crypto.Keccak256(slot.Bytes()))
	for len(out) < size {
		w := db.GetState(account, common.BigToHash(data))
		out = append(out, w[:min(32, size-len(out))]...)
		data.Add(data, common.Big1)
	}
	return out
}

// BaseECDSARevoked reports whether an account disabled its ECDSA key: an
// EIP-7702 delegation to PQLeanDeleGator with the ECDSA-disabled flag set.
func BaseECDSARevoked(db vm.StateDB, account common.Address) bool {
	addr, ok := types.ParseDelegation(db.GetCode(account))
	if !ok || addr != BasePQLeanDeleGator {
		return false
	}
	return db.GetState(account, BasePQStorage) != (common.Hash{})
}

// baseWindowMillis normalizes a validity window bound to milliseconds.
func baseWindowMillis(v uint64) *big.Int {
	r := new(big.Int).SetUint64(v)
	if v < baseTxMillisThreshold {
		r.Mul(r, big.NewInt(1000))
	}
	return r
}

// CheckBaseTxWindow checks valid_after and valid_before against a block time
// in seconds. Zero bounds are open.
func CheckBaseTxWindow(tx *types.BaseTx, blockTime uint64) error {
	now := new(big.Int).Mul(new(big.Int).SetUint64(blockTime), big.NewInt(1000))
	if tx.ValidAfter != 0 && now.Cmp(baseWindowMillis(tx.ValidAfter)) < 0 {
		return ErrBaseTxNotYetValid
	}
	if tx.ValidBefore != 0 && now.Cmp(baseWindowMillis(tx.ValidBefore)) >= 0 {
		return ErrBaseTxExpired
	}
	return nil
}

// BaseTxStaticIntrinsicGas returns the intrinsic gas of a Base Transaction
// without its sender_auth cost.
func BaseTxStaticIntrinsicGas(tx *types.BaseTx, sender common.Address) uint64 {
	gas := uint64(BaseTxBaseCost)
	for _, b := range tx.PayloadBytes() {
		if b == 0 {
			gas += params.TxDataZeroGas
		} else {
			gas += params.TxDataNonZeroGasEIP2028
		}
	}
	first := true
	for _, phase := range tx.Calls {
		for _, call := range phase {
			if first {
				if call.To != nil && *call.To != sender {
					gas += BaseTxFirstCallCost
				}
				first = false
			}
			if call.Value != nil && !call.Value.IsZero() && (call.To == nil || *call.To != sender) {
				gas += BaseTxValueTransferCost
			}
		}
	}
	return gas
}

// baseVerifyInput ABI-encodes verify(key, hash, signature).
func baseVerifyInput(key []byte, hash common.Hash, sig []byte) []byte {
	pad := func(n int) int { return (n + 31) / 32 * 32 }
	input := make([]byte, 4+32*3+32+pad(len(key))+32+pad(len(sig)))
	copy(input, baseVerifySelector)
	new(uint256.Int).SetUint64(0x60).PutUint256(input[4:36])
	copy(input[36:68], hash.Bytes())
	sigOffset := 0x60 + 32 + pad(len(key))
	new(uint256.Int).SetUint64(uint64(sigOffset)).PutUint256(input[68:100])
	new(uint256.Int).SetUint64(uint64(len(key))).PutUint256(input[100:132])
	copy(input[132:], key)
	at := 4 + sigOffset
	new(uint256.Int).SetUint64(uint64(len(sig))).PutUint256(input[at : at+32])
	copy(input[at+32:], sig)
	return input
}

// authenticateBaseK1 checks a 65-byte r || s || v signature by the sender.
func authenticateBaseK1(db vm.StateDB, sender common.Address, hash common.Hash, sig []byte) error {
	if len(sig) != crypto.SignatureLength {
		return ErrBaseTxAuth
	}
	rsv := common.CopyBytes(sig)
	if rsv[64] >= 27 {
		rsv[64] -= 27
	}
	pub, err := crypto.SigToPub(hash.Bytes(), rsv)
	if err != nil || crypto.PubkeyToAddress(*pub) != sender {
		return ErrBaseTxAuth
	}
	if BaseECDSARevoked(db, sender) {
		return ErrBaseECDSADisabled
	}
	return nil
}

// AuthenticateBaseTx authenticates sender_auth (see the gas schedule) and
// returns its intrinsic cost.
func AuthenticateBaseTx(evm *vm.EVM, sender common.Address, hash common.Hash, auth []byte) (uint64, error) {
	if len(auth) < common.AddressLength {
		return 0, types.ErrBaseTxSenderAuth
	}
	authenticator, data := common.BytesToAddress(auth[:common.AddressLength]), auth[common.AddressLength:]
	switch authenticator {
	case BaseK1Authenticator:
		if err := authenticateBaseK1(evm.StateDB, sender, hash, data); err != nil {
			return 0, err
		}
		return BaseTxK1AuthCost, nil
	case sender:
	default:
		return 0, fmt.Errorf("%w: unknown authenticator %v", ErrBaseTxAuth, authenticator)
	}
	signers := BaseSigners(evm.StateDB, sender)
	if len(signers) == 0 {
		return 0, fmt.Errorf("%w: no signers", ErrBaseTxAuth)
	}
	initial := vm.NewGasBudget(BaseTxAuthGasCap, 0)
	budget := initial
	offset := 0
	for _, signer := range signers {
		if len(data) < offset+2 {
			return 0, ErrBaseTxAuth
		}
		end := offset + 2 + (int(data[offset])<<8 | int(data[offset+1]))
		if len(data) < end || len(signer.Key) == 0 {
			return 0, ErrBaseTxAuth
		}
		ret, left, err := evm.StaticCall(sender, signer.Verifier, baseVerifyInput(signer.Key, hash, data[offset+2:end]), budget)
		budget = left
		if err != nil {
			return 0, fmt.Errorf("%w: %v", ErrBaseTxAuth, err)
		}
		if len(ret) != 32 || !bytes.Equal(ret[:4], baseVerifySelector) || !bytes.Equal(ret[4:], make([]byte, 28)) {
			return 0, ErrBaseTxAuth
		}
		offset = end
	}
	if offset != len(data) {
		return 0, ErrBaseTxAuth
	}
	return budget.Used(initial) + BaseTxAuthOverhead, nil
}

// ValidatePQBaseTx runs the stateful checks of the "base" PQ mode for the
// transaction pool against a copy of the head state: the sender_auth
// authentication, validity window and intrinsic gas of a Base Transaction,
// and the ECDSA revocation of the sender of any other transaction.
func ValidatePQBaseTx(config *params.ChainConfig, head *types.Header, statedb *state.StateDB, tx *types.Transaction, from common.Address) error {
	if !config.IsPQBase() {
		return nil
	}
	btx := tx.BaseTxData()
	if btx == nil {
		if BaseECDSARevoked(statedb, from) {
			return ErrBaseECDSADisabled
		}
		return nil
	}
	if err := btx.Validate(); err != nil {
		return err
	}
	if err := CheckBaseTxWindow(btx, head.Time+1); err != nil {
		return err
	}
	var baseFee *big.Int
	if head.BaseFee != nil {
		baseFee = new(big.Int).Set(head.BaseFee)
	}
	blockCtx := vm.BlockContext{
		CanTransfer:      CanTransfer,
		Transfer:         Transfer,
		GetHash:          func(uint64) common.Hash { return common.Hash{} },
		Coinbase:         head.Coinbase,
		GasLimit:         head.GasLimit,
		BlockNumber:      new(big.Int).Add(head.Number, common.Big1),
		Time:             head.Time + 1,
		Difficulty:       new(big.Int),
		BaseFee:          baseFee,
		Random:           &common.Hash{},
		CostPerStateByte: params.CostPerStateByte,
	}
	evm := vm.NewEVM(blockCtx, statedb, config, vm.Config{NoBaseFee: true})
	evm.SetTxContext(vm.TxContext{Origin: from, GasPrice: new(uint256.Int)})
	statedb.Prepare(evm.GetRules(), from, head.Coinbase, nil, vm.ActivePrecompiles(evm.GetRules()), nil)
	authCost, err := AuthenticateBaseTx(evm, from, btx.SigningHash(config.ChainID), btx.SenderAuth)
	if err != nil {
		return err
	}
	if intrinsic := BaseTxStaticIntrinsicGas(btx, from) + authCost; tx.Gas() < intrinsic {
		return fmt.Errorf("%w: have %d, want %d", ErrIntrinsicGas, tx.Gas(), intrinsic)
	}
	return nil
}

// executeBase runs a Base Transaction: authenticate the sender, buy gas, consume the nonce and run the call phases in order. A
// phase is atomic: if any of its calls fails, the phase is reverted and no
// later phase runs. The receipt succeeds only if every phase succeeded.
func (st *stateTransition) executeBase(rules params.Rules) (*ExecutionResult, error) {
	msg := st.msg
	btx := msg.BaseTx
	if !rules.IsPQBase {
		return nil, ErrBaseTxNotSupported
	}
	if err := btx.Validate(); err != nil {
		return nil, err
	}
	if err := CheckBaseTxWindow(btx, st.evm.Context.Time); err != nil {
		return nil, err
	}
	if err := st.preCheck(rules); err != nil {
		return nil, err
	}
	st.state.Prepare(rules, msg.From, st.evm.Context.Coinbase, msg.To, vm.ActivePrecompiles(rules), nil)

	authCost, err := AuthenticateBaseTx(st.evm, msg.From, msg.BaseSigHash, btx.SenderAuth)
	if err != nil {
		return nil, err
	}
	intrinsicGas := BaseTxStaticIntrinsicGas(btx, msg.From) + authCost
	if msg.GasLimit < intrinsicGas {
		return nil, fmt.Errorf("%w: have %d, want %d", ErrIntrinsicGas, msg.GasLimit, intrinsicGas)
	}
	st.initRuntimeGasBudget(rules, intrinsicGas)
	st.state.SetNonce(msg.From, st.state.GetNonce(msg.From)+1, tracing.NonceChangeEoACall)

	var vmerr error
	for i, phase := range btx.Calls {
		snapshot := st.state.Snapshot()
		if err := st.executeBasePhase(rules, phase); err != nil {
			st.state.RevertToSnapshot(snapshot)
			vmerr = fmt.Errorf("phase %d: %w", i, err)
			break
		}
		st.state.ApplyPendingDelegations()
	}

	gasUsed, peakUsed, gasUsage, err := st.settleGas(rules, 0)
	if err != nil {
		return nil, err
	}
	effectiveTip := msg.GasPrice
	if rules.IsLondon {
		baseFee, overflow := uint256.FromBig(st.evm.Context.BaseFee)
		if overflow {
			return nil, fmt.Errorf("invalid baseFee: %v", st.evm.Context.BaseFee)
		}
		effectiveTip = new(uint256.Int).Sub(msg.GasPrice, baseFee)
	}
	if st.evm.Config.NoBaseFee && msg.GasFeeCap.Sign() == 0 && msg.GasTipCap.Sign() == 0 {
		effectiveTip = new(uint256.Int)
	}
	fee := new(uint256.Int).SetUint64(gasUsed)
	fee.Mul(fee, effectiveTip)
	st.state.AddBalance(st.evm.Context.Coinbase, fee, tracing.BalanceIncreaseRewardTransactionFee)

	return &ExecutionResult{
		UsedGas:    gasUsed,
		MaxUsedGas: peakUsed,
		Err:        vmerr,
		GasUsage:   gasUsage,
	}, nil
}

// executeBasePhase runs the calls of one phase from the sender, stopping at
// the first failure.
func (st *stateTransition) executeBasePhase(rules params.Rules, phase []types.BaseCall) error {
	from := st.msg.From
	for _, call := range phase {
		to := *call.To
		value := call.Value
		if value == nil {
			value = new(uint256.Int)
		}
		if !value.IsZero() && !st.evm.Context.CanTransfer(st.state, from, value) {
			return ErrInsufficientFundsForTransfer
		}
		if rules.IsAmsterdam {
			if !st.chargeCallRecipientEIP2780(to, value) {
				st.haltTopFrame(vm.CALL, to, call.Data, value)
				return vm.ErrOutOfGas
			}
		} else if addr, ok := types.ParseDelegationForFork(st.state.GetCode(to), rules.IsBogota); ok {
			st.state.AddAddressToAccessList(addr)
		}
		prior := st.gasRemaining
		child := st.gasRemaining.ForwardAll()
		st.traceBudgetChange(prior, tracing.GasChangeTxGasForwarded)

		_, result, err := st.evm.Call(from, to, call.Data, child, value)
		st.gasRemaining.Absorb(result, st.evm.Config.Tracer)
		if err != nil {
			if rules.IsAmsterdam && !value.IsZero() && st.state.Empty(to) {
				st.gasRemaining.RefundState(params.AccountCreationSize * st.evm.Context.CostPerStateByte)
			}
			if rules.IsAmsterdam && err != vm.ErrExecutionReverted {
				st.gasRemaining.DrainExecution()
			}
			return err
		}
	}
	return nil
}
