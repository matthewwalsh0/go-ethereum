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
	"io"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqsig"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/holiman/uint256"
)

// MonadTxType is the type of a Monad native transaction with flexible
// authentication, accepted only by chains with pqMode "monad".
const MonadTxType = 0x40

// Feature keys of a type 0x40 transaction.
const (
	monadFeatureNonce      = 0x01
	monadFeatureGasLimit   = 0x02
	monadFeatureCall       = 0x03
	monadFeatureAccessList = 0x04
	monadFeatureSignature  = 0x06
	monadFeatureFees       = 0x07
	monadCallDestination   = 0x08
	monadCallValue         = 0x09
	monadCallData          = 0x0a
	monadFeatureFlexAuth   = 0x0b
	monadFeatureSender     = 0x0c

	monadRequiredFeatures = 1<<monadFeatureNonce | 1<<monadFeatureGasLimit | 1<<monadFeatureCall | 1<<monadFeatureFees
)

// FLEX_AUTH schemes.
const (
	MonadSchemeMLDSA65        = 0x01
	MonadSchemeSLHDSASHA2128s = 0x02
)

// Errors of type 0x40 authentication.
var (
	ErrMonadUnknownScheme   = errors.New("monad tx: unknown flex auth scheme")
	ErrMonadAuthLength      = errors.New("monad tx: invalid flex auth key or signature length")
	ErrMonadSenderMismatch  = errors.New("monad tx: SENDER does not match the authenticated sender")
	ErrMonadInvalidFlexAuth = errors.New("monad tx: invalid flex auth signature")
)

// MonadFlexAuth is the FLEX_AUTH feature: [scheme_id, pp, auth_data].
type MonadFlexAuth struct {
	Scheme   uint8
	PP       []byte
	AuthData []byte
}

// MonadTx is a type 0x40 transaction:
//
//	0x40 || rlp([chain_id, [[key, value], ...]])
//
// with strictly ascending feature keys. The RPC submission form appends an
// empty auxiliary list as a third item.
type MonadTx struct {
	ChainID       uint64
	Nonce         uint64
	Gas           uint64
	To            *common.Address // nil means contract creation
	Value         *uint256.Int
	Data          []byte
	AccessList    AccessList
	HasAccessList bool // an absent ACCESS_LIST feature differs from an empty one
	GasTipCap     *uint256.Int
	GasFeeCap     *uint256.Int

	// Exactly one of the ECDSA signature (V, R, S) or Flex is set.
	V, R, S *big.Int
	Flex    *MonadFlexAuth

	Sender *common.Address // the SENDER feature, required with FLEX_AUTH
}

// monadAuthForm selects what fills the authentication slot of an encoding.
type monadAuthForm int

const (
	monadAuthFull         monadAuthForm = iota // the signature as carried
	monadAuthECDSASigning                      // 0x06 with an empty list
	monadAuthFlexSigning                       // 0x0b with auth_data emptied
)

// MonadSchemeLengths returns the public key and signature lengths of a
// FLEX_AUTH scheme.
func MonadSchemeLengths(scheme uint8) (pkLen, sigLen int, ok bool) {
	switch scheme {
	case MonadSchemeMLDSA65:
		return pqsig.MLDSA65PublicKeySize, pqsig.MLDSA65SignatureSize, true
	case MonadSchemeSLHDSASHA2128s:
		return pqsig.SLHDSASHA2128sPublicKeySize, pqsig.SLHDSASHA2128sSignatureSize, true
	}
	return 0, 0, false
}

// MonadFlexAddress returns the account a FLEX_AUTH key controls:
// keccak256(scheme_id || pp)[12:].
func MonadFlexAddress(scheme uint8, pp []byte) common.Address {
	return common.BytesToAddress(crypto.Keccak256([]byte{scheme}, pp)[12:])
}

// IsFlex reports whether the transaction authenticates with FLEX_AUTH.
func (tx *MonadTx) IsFlex() bool { return tx.Flex != nil }

// Canonical returns the canonical encoding 0x40 || rlp([chain_id, features]).
func (tx *MonadTx) Canonical() []byte {
	return append([]byte{MonadTxType}, tx.body(monadAuthFull, false)...)
}

// Submission returns the RPC submission encoding, which appends an empty
// auxiliary list to the canonical body.
func (tx *MonadTx) Submission() []byte {
	return append([]byte{MonadTxType}, tx.body(monadAuthFull, true)...)
}

// SigningPayload returns the signed bytes: the canonical encoding with the
// ECDSA signature replaced by an empty list, or with the FLEX_AUTH
// auth_data emptied.
func (tx *MonadTx) SigningPayload() []byte {
	form := monadAuthECDSASigning
	if tx.Flex != nil {
		form = monadAuthFlexSigning
	}
	return append([]byte{MonadTxType}, tx.body(form, false)...)
}

// SigningHash returns keccak256 of SigningPayload.
func (tx *MonadTx) SigningHash() common.Hash {
	return crypto.Keccak256Hash(tx.SigningPayload())
}

// VerifyFlex authenticates a FLEX_AUTH transaction and returns its sender:
// the scheme must be known, the key and signature must have its lengths,
// SENDER must be the key's address and the signature must verify.
func (tx *MonadTx) VerifyFlex() (common.Address, error) {
	if tx.Flex == nil || tx.Sender == nil {
		return common.Address{}, ErrInvalidSig
	}
	pkLen, sigLen, ok := MonadSchemeLengths(tx.Flex.Scheme)
	if !ok {
		return common.Address{}, ErrMonadUnknownScheme
	}
	if len(tx.Flex.PP) != pkLen || len(tx.Flex.AuthData) != sigLen {
		return common.Address{}, ErrMonadAuthLength
	}
	if MonadFlexAddress(tx.Flex.Scheme, tx.Flex.PP) != *tx.Sender {
		return common.Address{}, ErrMonadSenderMismatch
	}
	digest := tx.SigningHash()
	var valid bool
	switch tx.Flex.Scheme {
	case MonadSchemeMLDSA65:
		valid = pqsig.VerifyMLDSA65(tx.Flex.PP, digest[:], tx.Flex.AuthData)
	case MonadSchemeSLHDSASHA2128s:
		valid = pqsig.VerifySLHDSASHA2128s(tx.Flex.PP, digest[:], tx.Flex.AuthData)
	}
	if !valid {
		return common.Address{}, ErrMonadInvalidFlexAuth
	}
	return *tx.Sender, nil
}

func monadEntry(key byte, value []byte) []byte {
	return rlpList(append([]byte{key}, value...))
}

func rlpList(payload []byte) []byte {
	var head []byte
	if size := len(payload); size < 56 {
		head = []byte{0xc0 + byte(size)}
	} else {
		var n []byte
		for ; size > 0; size >>= 8 {
			n = append([]byte{byte(size)}, n...)
		}
		head = append([]byte{0xf7 + byte(len(n))}, n...)
	}
	return append(head, payload...)
}

func rlpValue(v any) []byte {
	enc, err := rlp.EncodeToBytes(v)
	if err != nil {
		panic(err)
	}
	return enc
}

func uint256OrZero(v *uint256.Int) *uint256.Int {
	if v == nil {
		return new(uint256.Int)
	}
	return v
}

func (tx *MonadTx) body(form monadAuthForm, submission bool) []byte {
	var features []byte
	features = append(features, monadEntry(monadFeatureNonce, rlpValue(tx.Nonce))...)
	features = append(features, monadEntry(monadFeatureGasLimit, rlpValue(tx.Gas))...)

	var to []byte
	if tx.To != nil {
		to = tx.To.Bytes()
	}
	var call []byte
	call = append(call, monadEntry(monadCallDestination, rlpValue(to))...)
	call = append(call, monadEntry(monadCallValue, rlpValue(uint256OrZero(tx.Value)))...)
	call = append(call, monadEntry(monadCallData, rlpValue(tx.Data))...)
	features = append(features, monadEntry(monadFeatureCall, rlpList(call))...)

	if tx.HasAccessList {
		al := tx.AccessList
		if al == nil {
			al = AccessList{}
		}
		features = append(features, monadEntry(monadFeatureAccessList, rlpValue(al))...)
	}
	if tx.Flex == nil {
		var sig []byte
		if form == monadAuthFull {
			sig = append(sig, rlpValue(tx.V)...)
			sig = append(sig, rlpValue(tx.R)...)
			sig = append(sig, rlpValue(tx.S)...)
		}
		features = append(features, monadEntry(monadFeatureSignature, rlpList(sig))...)
	}
	fees := append(rlpValue(uint256OrZero(tx.GasTipCap)), rlpValue(uint256OrZero(tx.GasFeeCap))...)
	features = append(features, monadEntry(monadFeatureFees, rlpList(fees))...)
	if tx.Flex != nil {
		var auth []byte
		auth = append(auth, rlpValue(tx.Flex.Scheme)...)
		auth = append(auth, rlpValue(tx.Flex.PP)...)
		if form == monadAuthFlexSigning {
			auth = append(auth, 0x80)
		} else {
			auth = append(auth, rlpValue(tx.Flex.AuthData)...)
		}
		features = append(features, monadEntry(monadFeatureFlexAuth, rlpList(auth))...)
	}
	if tx.Sender != nil {
		features = append(features, monadEntry(monadFeatureSender, rlpValue(tx.Sender.Bytes()))...)
	}

	payload := rlpValue(tx.ChainID)
	payload = append(payload, rlpList(features)...)
	if submission {
		payload = append(payload, 0xc0)
	}
	return rlpList(payload)
}

// EncodeRLP writes the canonical body, so that the default typed hashing of
// the transaction is keccak256(0x40 || canonical body).
func (tx *MonadTx) EncodeRLP(w io.Writer) error {
	_, err := w.Write(tx.body(monadAuthFull, false))
	return err
}

// splitOnly splits exactly one RLP item off b and requires b to hold nothing
// else.
func splitOnly(b []byte) (rlp.Kind, []byte, error) {
	kind, content, rest, err := rlp.Split(b)
	if err != nil {
		return 0, nil, err
	}
	if len(rest) != 0 {
		return 0, nil, errors.New("monad tx: trailing bytes in feature value")
	}
	return kind, content, nil
}

func monadString(b []byte) ([]byte, error) {
	kind, content, err := splitOnly(b)
	if err != nil {
		return nil, err
	}
	if kind == rlp.List {
		return nil, errors.New("monad tx: expected string, got list")
	}
	return content, nil
}

func monadList(b []byte) ([]byte, error) {
	kind, content, err := splitOnly(b)
	if err != nil {
		return nil, err
	}
	if kind != rlp.List {
		return nil, errors.New("monad tx: expected list")
	}
	return content, nil
}

func monadUint(b []byte, bits int) (*uint256.Int, error) {
	content, err := monadString(b)
	if err != nil {
		return nil, err
	}
	return monadUintContent(content, bits)
}

// monadUintContent decodes the content of an RLP string as a canonical
// unsigned integer of at most bits bits.
func monadUintContent(content []byte, bits int) (*uint256.Int, error) {
	if len(content) > 0 && content[0] == 0 {
		return nil, rlp.ErrCanonInt
	}
	if len(content)*8 > bits {
		return nil, errors.New("monad tx: integer overflow")
	}
	return new(uint256.Int).SetBytes(content), nil
}

func monadUint64(b []byte) (uint64, error) {
	v, err := monadUint(b, 64)
	if err != nil {
		return 0, err
	}
	return v.Uint64(), nil
}

// monadEntries splits a list payload into [key, value] entries, requiring
// unique, strictly ascending single-byte keys.
func monadEntries(content []byte, visit func(key byte, value []byte) error) error {
	previous := byte(0)
	for len(content) > 0 {
		kind, pair, rest, err := rlp.Split(content)
		if err != nil {
			return err
		}
		if kind != rlp.List {
			return errors.New("monad tx: feature entry is not a list")
		}
		content = rest
		keyKind, key, value, err := rlp.Split(pair)
		if err != nil {
			return err
		}
		if keyKind == rlp.List || len(key) != 1 || key[0] <= previous {
			return errors.New("monad tx: feature keys must be unique ascending single bytes")
		}
		previous = key[0]
		if err := visit(key[0], value); err != nil {
			return err
		}
	}
	return nil
}

func (tx *MonadTx) decodeBody(input []byte) error {
	kind, body, rest, err := rlp.Split(input)
	if err != nil {
		return err
	}
	if kind != rlp.List || len(rest) != 0 {
		return errors.New("monad tx: invalid body")
	}
	ckind, chainIDBytes, body, err := rlp.Split(body)
	if err != nil {
		return err
	}
	if ckind == rlp.List {
		return errors.New("monad tx: invalid chain id")
	}
	chainID, err := monadUintContent(chainIDBytes, 64)
	if err != nil {
		return err
	}
	fkind, features, body, err := rlp.Split(body)
	if err != nil {
		return err
	}
	if fkind != rlp.List {
		return errors.New("monad tx: features must be a list")
	}
	if len(body) != 0 {
		// The RPC submission form carries an empty auxiliary list.
		akind, aux, trailing, err := rlp.Split(body)
		if err != nil {
			return err
		}
		if akind != rlp.List || len(trailing) != 0 {
			return errors.New("monad tx: invalid auxiliary data")
		}
		if len(aux) != 0 {
			return errors.New("monad tx: auxiliary data must be empty")
		}
	}

	*tx = MonadTx{ChainID: chainID.Uint64()}
	var (
		present     uint64
		callFields  int
		unsupported bool
	)
	err = monadEntries(features, func(key byte, value []byte) error {
		switch key {
		case monadFeatureNonce:
			v, err := monadUint64(value)
			if err != nil {
				return err
			}
			tx.Nonce = v
		case monadFeatureGasLimit:
			v, err := monadUint64(value)
			if err != nil {
				return err
			}
			tx.Gas = v
		case monadFeatureCall:
			call, err := monadList(value)
			if err != nil {
				return err
			}
			err = monadEntries(call, func(key byte, field []byte) error {
				switch key {
				case monadCallDestination:
					to, err := monadString(field)
					if err != nil {
						return err
					}
					switch len(to) {
					case 0:
						tx.To = nil
					case common.AddressLength:
						addr := common.BytesToAddress(to)
						tx.To = &addr
					default:
						return errors.New("monad tx: invalid call destination")
					}
				case monadCallValue:
					v, err := monadUint(field, 256)
					if err != nil {
						return err
					}
					tx.Value = v
				case monadCallData:
					data, err := monadString(field)
					if err != nil {
						return err
					}
					tx.Data = common.CopyBytes(data)
				default:
					return errors.New("monad tx: unknown call field")
				}
				callFields++
				return nil
			})
			if err != nil {
				return err
			}
		case monadFeatureAccessList:
			var al AccessList
			if err := rlp.DecodeBytes(value, &al); err != nil {
				return err
			}
			if al == nil {
				al = AccessList{}
			}
			tx.AccessList, tx.HasAccessList = al, true
		case monadFeatureSignature:
			sig, err := monadList(value)
			if err != nil {
				return err
			}
			var parts [3][]byte
			for i := range parts {
				var kind rlp.Kind
				kind, parts[i], sig, err = rlp.Split(sig)
				if err != nil {
					return err
				}
				if kind == rlp.List {
					return errors.New("monad tx: invalid signature")
				}
			}
			if len(sig) != 0 {
				return errors.New("monad tx: invalid signature")
			}
			parity, err := monadUintContent(parts[0], 8)
			if err != nil {
				return err
			}
			if parity.Uint64() > 1 {
				return errors.New("monad tx: invalid signature parity")
			}
			r, err := monadUintContent(parts[1], 256)
			if err != nil {
				return err
			}
			s, err := monadUintContent(parts[2], 256)
			if err != nil {
				return err
			}
			tx.V, tx.R, tx.S = parity.ToBig(), r.ToBig(), s.ToBig()
		case monadFeatureFees:
			fees, err := monadList(value)
			if err != nil {
				return err
			}
			var parts [2][]byte
			for i := range parts {
				var kind rlp.Kind
				kind, parts[i], fees, err = rlp.Split(fees)
				if err != nil {
					return err
				}
				if kind == rlp.List {
					return errors.New("monad tx: invalid fees")
				}
			}
			if len(fees) != 0 {
				return errors.New("monad tx: invalid fees")
			}
			if tx.GasTipCap, err = monadUintContent(parts[0], 128); err != nil {
				return err
			}
			if tx.GasFeeCap, err = monadUintContent(parts[1], 128); err != nil {
				return err
			}
		case monadFeatureFlexAuth:
			auth, err := monadList(value)
			if err != nil {
				return err
			}
			var parts [3][]byte
			for i := range parts {
				var kind rlp.Kind
				kind, parts[i], auth, err = rlp.Split(auth)
				if err != nil {
					return err
				}
				if kind == rlp.List {
					return errors.New("monad tx: invalid flex auth")
				}
			}
			if len(auth) != 0 {
				return errors.New("monad tx: invalid flex auth")
			}
			scheme, err := monadUintContent(parts[0], 8)
			if err != nil {
				return err
			}
			tx.Flex = &MonadFlexAuth{
				Scheme:   uint8(scheme.Uint64()),
				PP:       common.CopyBytes(parts[1]),
				AuthData: common.CopyBytes(parts[2]),
			}
		case monadFeatureSender:
			sender, err := monadString(value)
			if err != nil {
				return err
			}
			if len(sender) != common.AddressLength {
				return errors.New("monad tx: invalid SENDER")
			}
			addr := common.BytesToAddress(sender)
			tx.Sender = &addr
		default:
			// Future features must still be one well-formed item.
			if _, _, err := splitOnly(value); err != nil {
				return err
			}
			unsupported = true
			return nil
		}
		present |= 1 << key
		return nil
	})
	if err != nil {
		return err
	}
	if unsupported {
		return errors.New("monad tx: unsupported feature")
	}
	if present&monadRequiredFeatures != monadRequiredFeatures {
		return errors.New("monad tx: missing baseline feature")
	}
	if callFields != 3 {
		return errors.New("monad tx: missing call field")
	}
	hasSig := present&(1<<monadFeatureSignature) != 0
	switch {
	case hasSig && tx.Flex != nil:
		return errors.New("monad tx: ECDSA signature and FLEX_AUTH are exclusive")
	case !hasSig && tx.Flex == nil:
		return errors.New("monad tx: missing sender authentication")
	case tx.Flex != nil && tx.Sender == nil:
		return errors.New("monad tx: FLEX_AUTH requires SENDER")
	}
	return nil
}

// copy creates a deep copy of the transaction data and initializes all fields.
func (tx *MonadTx) copy() TxData {
	cpy := &MonadTx{
		ChainID:       tx.ChainID,
		Nonce:         tx.Nonce,
		Gas:           tx.Gas,
		To:            copyAddressPtr(tx.To),
		Value:         new(uint256.Int).Set(uint256OrZero(tx.Value)),
		Data:          common.CopyBytes(tx.Data),
		HasAccessList: tx.HasAccessList,
		GasTipCap:     new(uint256.Int).Set(uint256OrZero(tx.GasTipCap)),
		GasFeeCap:     new(uint256.Int).Set(uint256OrZero(tx.GasFeeCap)),
		Sender:        copyAddressPtr(tx.Sender),
	}
	if tx.AccessList != nil {
		cpy.AccessList = make(AccessList, len(tx.AccessList))
		copy(cpy.AccessList, tx.AccessList)
	}
	if tx.Flex != nil {
		cpy.Flex = &MonadFlexAuth{
			Scheme:   tx.Flex.Scheme,
			PP:       common.CopyBytes(tx.Flex.PP),
			AuthData: common.CopyBytes(tx.Flex.AuthData),
		}
	} else {
		cpy.V, cpy.R, cpy.S = new(big.Int), new(big.Int), new(big.Int)
		if tx.V != nil {
			cpy.V.Set(tx.V)
		}
		if tx.R != nil {
			cpy.R.Set(tx.R)
		}
		if tx.S != nil {
			cpy.S.Set(tx.S)
		}
	}
	return cpy
}

// accessors for innerTx.
func (tx *MonadTx) txType() byte           { return MonadTxType }
func (tx *MonadTx) chainID() *big.Int      { return new(big.Int).SetUint64(tx.ChainID) }
func (tx *MonadTx) accessList() AccessList { return tx.AccessList }
func (tx *MonadTx) data() []byte           { return tx.Data }
func (tx *MonadTx) gas() uint64            { return tx.Gas }
func (tx *MonadTx) gasFeeCap() *big.Int    { return uint256OrZero(tx.GasFeeCap).ToBig() }
func (tx *MonadTx) gasTipCap() *big.Int    { return uint256OrZero(tx.GasTipCap).ToBig() }
func (tx *MonadTx) gasPrice() *big.Int     { return tx.gasFeeCap() }
func (tx *MonadTx) value() *big.Int        { return uint256OrZero(tx.Value).ToBig() }
func (tx *MonadTx) nonce() uint64          { return tx.Nonce }
func (tx *MonadTx) to() *common.Address    { return tx.To }

func (tx *MonadTx) effectiveGasPrice(dst *big.Int, baseFee *big.Int) *big.Int {
	feeCap, tipCap := tx.gasFeeCap(), tx.gasTipCap()
	if baseFee == nil {
		return dst.Set(feeCap)
	}
	tip := dst.Sub(feeCap, baseFee)
	if tip.Cmp(tipCap) > 0 {
		tip.Set(tipCap)
	}
	return tip.Add(tip, baseFee)
}

// rawSignatureValues returns the ECDSA signature, or zeros for FLEX_AUTH.
func (tx *MonadTx) rawSignatureValues() (v, r, s *big.Int) {
	if tx.Flex != nil || tx.V == nil || tx.R == nil || tx.S == nil {
		return new(big.Int), new(big.Int), new(big.Int)
	}
	return tx.V, tx.R, tx.S
}

func (tx *MonadTx) setSignatureValues(chainID, v, r, s *big.Int) {
	if chainID != nil {
		tx.ChainID = chainID.Uint64()
	}
	tx.Flex = nil
	tx.V, tx.R, tx.S = v, r, s
}

func (tx *MonadTx) encode(b *bytes.Buffer) error {
	_, err := b.Write(tx.body(monadAuthFull, false))
	return err
}

func (tx *MonadTx) decode(input []byte) error {
	return tx.decodeBody(input)
}

func (tx *MonadTx) sigHash(chainID *big.Int) common.Hash {
	if chainID != nil && chainID.IsUint64() && chainID.Uint64() != tx.ChainID {
		cpy := *tx
		cpy.ChainID = chainID.Uint64()
		return cpy.SigningHash()
	}
	return tx.SigningHash()
}
