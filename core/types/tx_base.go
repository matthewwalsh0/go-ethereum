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

package types

import (
	"bytes"
	"errors"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/holiman/uint256"
)

// BaseTxType is the type of a Base Transaction (EIP-8130 / EIP-8430 subset),
// accepted only by chains with pqMode "base".
const BaseTxType = 0x79

// baseTxSenderDomain is the second byte of the sender signing domain 0x7900.
const baseTxSenderDomain = 0x00

// Errors of the accepted Base Transaction subset.
var (
	ErrBaseTxSender         = errors.New("base tx: sender must be a 20-byte address")
	ErrBaseTxPayer          = errors.New("base tx: payer and payer_auth must be empty")
	ErrBaseTxNonceKey       = errors.New("base tx: nonce_key must be 0")
	ErrBaseTxAccountChanges = errors.New("base tx: account_changes must be empty")
	ErrBaseTxCallTarget     = errors.New("base tx: call target must not be empty")
	ErrBaseTxSenderAuth     = errors.New("base tx: sender_auth must hold a 20-byte authenticator")
)

// BaseCall is one call of a Base Transaction phase: rlp([to, value, data]).
type BaseCall struct {
	To    *common.Address `rlp:"nil"`
	Value *uint256.Int
	Data  []byte
}

// BaseTx is a Base Transaction:
//
//	0x79 || rlp([chain_id, sender, nonce_key, nonce_sequence, valid_after,
//	  valid_before, max_priority_fee_per_gas, max_fee_per_gas, gas_limit,
//	  account_changes, calls, metadata, payer, sender_auth, payer_auth])
type BaseTx struct {
	ChainID        *big.Int
	Sender         *common.Address `rlp:"nil"`
	NonceKey       *uint256.Int
	NonceSequence  uint64
	ValidAfter     uint64
	ValidBefore    uint64
	GasTipCap      *big.Int
	GasFeeCap      *big.Int
	Gas            uint64
	AccountChanges []rlp.RawValue
	Calls          [][]BaseCall
	Metadata       []byte
	Payer          []byte
	SenderAuth     []byte
	PayerAuth      []byte
}

// Validate checks the transaction against the subset of Base Transactions
// this devnet supports.
func (tx *BaseTx) Validate() error {
	if tx.Sender == nil {
		return ErrBaseTxSender
	}
	if len(tx.Payer) != 0 || len(tx.PayerAuth) != 0 {
		return ErrBaseTxPayer
	}
	if tx.NonceKey != nil && !tx.NonceKey.IsZero() {
		return ErrBaseTxNonceKey
	}
	if len(tx.AccountChanges) != 0 {
		return ErrBaseTxAccountChanges
	}
	for _, phase := range tx.Calls {
		for _, call := range phase {
			if call.To == nil {
				return ErrBaseTxCallTarget
			}
		}
	}
	if len(tx.SenderAuth) < common.AddressLength {
		return ErrBaseTxSenderAuth
	}
	return nil
}

// SigningHash returns the sender signing hash:
//
//	keccak256(0x7900 || rlp([chain_id, sender, nonce_key, nonce_sequence,
//	  valid_after, valid_before, max_priority_fee_per_gas, max_fee_per_gas,
//	  gas_limit, account_changes, calls, metadata, payer]))
func (tx *BaseTx) SigningHash(chainID *big.Int) common.Hash {
	if chainID == nil {
		chainID = tx.ChainID
	}
	payload, _ := rlp.EncodeToBytes([]any{
		chainID,
		tx.Sender,
		tx.nonceKey(),
		tx.NonceSequence,
		tx.ValidAfter,
		tx.ValidBefore,
		tx.GasTipCap,
		tx.GasFeeCap,
		tx.Gas,
		tx.accountChanges(),
		tx.calls(),
		tx.Metadata,
		tx.Payer,
	})
	return crypto.Keccak256Hash([]byte{BaseTxType, baseTxSenderDomain}, payload)
}

// PayloadBytes returns the RLP encoding of account_changes, calls and
// metadata, the bytes charged as transaction payload.
func (tx *BaseTx) PayloadBytes() []byte {
	var buf []byte
	for _, item := range []any{tx.accountChanges(), tx.calls(), tx.Metadata} {
		enc, _ := rlp.EncodeToBytes(item)
		buf = append(buf, enc...)
	}
	return buf
}

func (tx *BaseTx) nonceKey() *uint256.Int {
	if tx.NonceKey == nil {
		return new(uint256.Int)
	}
	return tx.NonceKey
}

func (tx *BaseTx) accountChanges() []rlp.RawValue {
	if tx.AccountChanges == nil {
		return []rlp.RawValue{}
	}
	return tx.AccountChanges
}

func (tx *BaseTx) calls() [][]BaseCall {
	if tx.Calls == nil {
		return [][]BaseCall{}
	}
	return tx.Calls
}

// copy creates a deep copy of the transaction data and initializes all fields.
func (tx *BaseTx) copy() TxData {
	cpy := &BaseTx{
		ChainID:       new(big.Int),
		Sender:        copyAddressPtr(tx.Sender),
		NonceKey:      new(uint256.Int),
		NonceSequence: tx.NonceSequence,
		ValidAfter:    tx.ValidAfter,
		ValidBefore:   tx.ValidBefore,
		GasTipCap:     new(big.Int),
		GasFeeCap:     new(big.Int),
		Gas:           tx.Gas,
		Metadata:      common.CopyBytes(tx.Metadata),
		Payer:         common.CopyBytes(tx.Payer),
		SenderAuth:    common.CopyBytes(tx.SenderAuth),
		PayerAuth:     common.CopyBytes(tx.PayerAuth),
	}
	if tx.ChainID != nil {
		cpy.ChainID.Set(tx.ChainID)
	}
	if tx.NonceKey != nil {
		cpy.NonceKey.Set(tx.NonceKey)
	}
	if tx.GasTipCap != nil {
		cpy.GasTipCap.Set(tx.GasTipCap)
	}
	if tx.GasFeeCap != nil {
		cpy.GasFeeCap.Set(tx.GasFeeCap)
	}
	cpy.AccountChanges = make([]rlp.RawValue, len(tx.AccountChanges))
	for i, change := range tx.AccountChanges {
		cpy.AccountChanges[i] = common.CopyBytes(change)
	}
	cpy.Calls = make([][]BaseCall, len(tx.Calls))
	for i, phase := range tx.Calls {
		cpy.Calls[i] = make([]BaseCall, len(phase))
		for j, call := range phase {
			value := new(uint256.Int)
			if call.Value != nil {
				value.Set(call.Value)
			}
			cpy.Calls[i][j] = BaseCall{To: copyAddressPtr(call.To), Value: value, Data: common.CopyBytes(call.Data)}
		}
	}
	return cpy
}

// accessors for innerTx.
func (tx *BaseTx) txType() byte           { return BaseTxType }
func (tx *BaseTx) chainID() *big.Int      { return tx.ChainID }
func (tx *BaseTx) accessList() AccessList { return nil }
func (tx *BaseTx) data() []byte           { return nil }
func (tx *BaseTx) gas() uint64            { return tx.Gas }
func (tx *BaseTx) gasFeeCap() *big.Int    { return tx.GasFeeCap }
func (tx *BaseTx) gasTipCap() *big.Int    { return tx.GasTipCap }
func (tx *BaseTx) gasPrice() *big.Int     { return tx.GasFeeCap }
func (tx *BaseTx) nonce() uint64          { return tx.NonceSequence }

// value returns the sum of the values of all calls.
func (tx *BaseTx) value() *big.Int {
	total := new(big.Int)
	for _, phase := range tx.Calls {
		for _, call := range phase {
			if call.Value != nil {
				total.Add(total, call.Value.ToBig())
			}
		}
	}
	return total
}

// to returns the target of the first call, or the sender when there are no
// calls: a Base Transaction never creates a contract.
func (tx *BaseTx) to() *common.Address {
	for _, phase := range tx.Calls {
		for _, call := range phase {
			if call.To != nil {
				return call.To
			}
		}
	}
	if tx.Sender != nil {
		return tx.Sender
	}
	return &common.Address{}
}

func (tx *BaseTx) effectiveGasPrice(dst *big.Int, baseFee *big.Int) *big.Int {
	if baseFee == nil {
		return dst.Set(tx.GasFeeCap)
	}
	tip := dst.Sub(tx.GasFeeCap, baseFee)
	if tip.Cmp(tx.GasTipCap) > 0 {
		tip.Set(tx.GasTipCap)
	}
	return tip.Add(tip, baseFee)
}

func (tx *BaseTx) rawSignatureValues() (v, r, s *big.Int) {
	return new(big.Int), new(big.Int), new(big.Int)
}

func (tx *BaseTx) setSignatureValues(chainID, v, r, s *big.Int) {
	tx.ChainID = chainID
}

func (tx *BaseTx) encode(b *bytes.Buffer) error {
	return rlp.Encode(b, tx)
}

func (tx *BaseTx) decode(input []byte) error {
	return rlp.DecodeBytes(input, tx)
}

func (tx *BaseTx) sigHash(chainID *big.Int) common.Hash {
	return tx.SigningHash(chainID)
}
