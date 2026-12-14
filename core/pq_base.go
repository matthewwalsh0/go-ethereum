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
// sender_auth_cost is 5100 for the native secp256k1 authenticator
// (address(1)), and otherwise the gas the Keystore authenticateActor
// STATICCALL used plus 2100.
const (
	BaseTxBaseCost          = 12000
	BaseTxFirstCallCost     = 2600
	BaseTxValueTransferCost = 6000
	BaseTxK1AuthCost        = 5100
	BaseTxAuthOverhead      = 2100

	// BaseTxAuthGasCap bounds the Keystore authentication STATICCALL.
	BaseTxAuthGasCap = 500_000

	// baseTxMillisThreshold separates validity window values in seconds
	// from values in milliseconds.
	baseTxMillisThreshold = 100_000_000_000
)

var (
	// BaseKeystoreAddress is the EIP-8130 Keystore.
	BaseKeystoreAddress = common.HexToAddress("0x813012Bd8D971928475235BBac6F0488c4A100AC")

	// BaseK1Authenticator is the native secp256k1 authenticator selector.
	BaseK1Authenticator = common.BytesToAddress([]byte{0x01})

	// authenticateActor(address,bytes32,bytes)
	baseAuthenticateActorSelector = crypto.Keccak256([]byte("authenticateActor(address,bytes32,bytes)"))[:4]

	ErrBaseTxAuth           = errors.New("base tx: sender authentication failed")
	ErrBaseTxNotYetValid    = errors.New("base tx: not yet valid")
	ErrBaseTxExpired        = errors.New("base tx: expired")
	ErrBaseTxNotSupported   = errors.New("base tx: not supported on this chain")
	ErrBaseECDSADisabled    = errors.New("ECDSA transactions are disabled for this account by the Keystore")
	errBaseTxAuthNoKeystore = errors.New("base tx: keystore not deployed")
)

// BaseKeystoreAccountStateSlot returns the Keystore storage slot holding the
// AccountState of an account: keccak256(abi.encode(account, uint256(1))).
func BaseKeystoreAccountStateSlot(account common.Address) common.Hash {
	var buf [64]byte
	copy(buf[12:32], account.Bytes())
	buf[63] = 1
	return crypto.Keccak256Hash(buf[:])
}

// BaseECDSARevoked reports whether the Keystore disabled the default ECDSA
// key of an account: bit 0 of its AccountState flags, bit 128 of the word.
func BaseECDSARevoked(db vm.StateDB, account common.Address) bool {
	word := db.GetState(BaseKeystoreAddress, BaseKeystoreAccountStateSlot(account))
	return word[15]&0x01 != 0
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

// baseAuthenticateInput ABI-encodes authenticateActor(sender, hash, auth).
func baseAuthenticateInput(sender common.Address, hash common.Hash, auth []byte) []byte {
	padded := (len(auth) + 31) / 32 * 32
	input := make([]byte, 4+32*4+padded)
	copy(input, baseAuthenticateActorSelector)
	copy(input[4+12:4+32], sender.Bytes())
	copy(input[36:68], hash.Bytes())
	new(uint256.Int).SetUint64(0x60).PutUint256(input[68:100])
	new(uint256.Int).SetUint64(uint64(len(auth))).PutUint256(input[100:132])
	copy(input[132:], auth)
	return input
}

// AuthenticateBaseTx authenticates sender_auth against the Keystore with a
// capped STATICCALL to authenticateActor(sender, hash, sender_auth). A
// revert or a zero actorId fails; any scope is accepted. It returns the
// sender_auth intrinsic cost.
func AuthenticateBaseTx(evm *vm.EVM, sender common.Address, hash common.Hash, auth []byte) (uint64, error) {
	if len(auth) < common.AddressLength {
		return 0, types.ErrBaseTxSenderAuth
	}
	if len(evm.StateDB.GetCode(BaseKeystoreAddress)) == 0 {
		return 0, errBaseTxAuthNoKeystore
	}
	budget := vm.NewGasBudget(BaseTxAuthGasCap, 0)
	ret, left, err := evm.StaticCall(sender, BaseKeystoreAddress, baseAuthenticateInput(sender, hash, auth), budget)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrBaseTxAuth, err)
	}
	if len(ret) < 64 || common.BytesToHash(ret[:32]) == (common.Hash{}) {
		return 0, ErrBaseTxAuth
	}
	if common.BytesToAddress(auth[:common.AddressLength]) == BaseK1Authenticator {
		return BaseTxK1AuthCost, nil
	}
	return left.Used(budget) + BaseTxAuthOverhead, nil
}

// ValidatePQBaseTx runs the stateful checks of the "base" PQ mode for the
// transaction pool against a copy of the head state: the Keystore
// authentication, validity window and intrinsic gas of a Base Transaction,
// and the Keystore ECDSA revocation of the sender of any other transaction.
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

// executeBase runs a Base Transaction: authenticate the sender with the
// Keystore, buy gas, consume the nonce and run the call phases in order. A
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
