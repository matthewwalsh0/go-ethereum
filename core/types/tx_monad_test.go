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
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

type monadVector struct {
	Name           string          `json:"name"`
	Stage          string          `json:"stage"`
	Scheme         uint8           `json:"scheme"`
	PP             hexutil.Bytes   `json:"pp"`
	Sender         *common.Address `json:"sender"`
	SigningPayload hexutil.Bytes   `json:"signingPayload"`
	SigningHash    common.Hash     `json:"signingHash"`
	Canonical      hexutil.Bytes   `json:"canonical"`
	Hash           common.Hash     `json:"hash"`
	Submission     hexutil.Bytes   `json:"submission"`
}

func monadSigner(chainID uint64) Signer {
	return LatestSigner(&params.ChainConfig{
		ChainID:     new(big.Int).SetUint64(chainID),
		LondonBlock: big.NewInt(0),
		CancunTime:  new(uint64),
		PragueTime:  new(uint64),
		PQMode:      params.PQModeMonad,
	})
}

// TestMonadFlexVectors checks the type 0x40 codec and FLEX_AUTH against the
// Monad test vectors.
func TestMonadFlexVectors(t *testing.T) {
	blob, err := os.ReadFile("testdata/monad_type40_flex_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		ChainID uint64        `json:"chainId"`
		Vectors []monadVector `json:"vectors"`
		Invalid []monadVector `json:"invalid"`
	}
	if err := json.Unmarshal(blob, &file); err != nil {
		t.Fatal(err)
	}
	signer := monadSigner(file.ChainID)

	for _, v := range file.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			var tx Transaction
			if err := tx.UnmarshalBinary(v.Submission); err != nil {
				t.Fatalf("decode submission: %v", err)
			}
			itx := tx.MonadTxData()
			if itx == nil || !itx.IsFlex() || itx.Flex.Scheme != v.Scheme || !bytes.Equal(itx.Flex.PP, v.PP) {
				t.Fatalf("unexpected decoded tx %+v", itx)
			}
			if got := itx.Canonical(); !bytes.Equal(got, v.Canonical) {
				t.Fatalf("canonical mismatch")
			}
			if got := itx.Submission(); !bytes.Equal(got, v.Submission) {
				t.Fatalf("submission re-encoding mismatch")
			}
			enc, err := tx.MarshalBinary()
			if err != nil || !bytes.Equal(enc, v.Canonical) {
				t.Fatalf("MarshalBinary is not canonical: %v", err)
			}
			if tx.Hash() != v.Hash {
				t.Fatalf("hash %x, want %x", tx.Hash(), v.Hash)
			}
			if crypto.Keccak256Hash(v.Canonical) != v.Hash {
				t.Fatalf("vector hash is not keccak(canonical)")
			}
			if got := itx.SigningPayload(); !bytes.Equal(got, v.SigningPayload) {
				t.Fatalf("signing payload mismatch")
			}
			if signer.Hash(&tx) != v.SigningHash {
				t.Fatalf("signing hash %x, want %x", signer.Hash(&tx), v.SigningHash)
			}
			if MonadFlexAddress(v.Scheme, v.PP) != *v.Sender {
				t.Fatalf("sender is not keccak(scheme||pp)[12:]")
			}
			from, err := Sender(signer, &tx)
			if err != nil {
				t.Fatalf("sender: %v", err)
			}
			if from != *v.Sender {
				t.Fatalf("sender %x, want %x", from, *v.Sender)
			}
			// The canonical form decodes to the same transaction.
			var canon Transaction
			if err := canon.UnmarshalBinary(v.Canonical); err != nil || canon.Hash() != v.Hash {
				t.Fatalf("decode canonical: %v", err)
			}
			// A tampered signature fails.
			bad := itx.copy().(*MonadTx)
			bad.Flex.AuthData[0] ^= 0xff
			if _, err := Sender(signer, NewTx(bad)); err == nil {
				t.Fatalf("tampered signature accepted")
			}
		})
	}
	for _, v := range file.Invalid {
		t.Run("invalid/"+v.Name, func(t *testing.T) {
			var tx Transaction
			if err := tx.UnmarshalBinary(v.Submission); err != nil {
				if v.Stage != "decode" {
					t.Fatalf("stage %s rejected at decode: %v", v.Stage, err)
				}
				return
			}
			if v.Stage == "decode" {
				t.Fatalf("decoded an invalid %s vector", v.Stage)
			}
			if _, err := Sender(signer, &tx); err == nil {
				t.Fatalf("invalid vector authenticated")
			}
		})
	}
}

// TestMonadECDSA round-trips an ECDSA-signed type 0x40 transaction.
func TestMonadECDSA(t *testing.T) {
	key, _ := crypto.GenerateKey()
	addr := crypto.PubkeyToAddress(key.PublicKey)
	signer := monadSigner(20143)
	to := common.Address{0x11}
	for _, sender := range []*common.Address{nil, &addr} {
		tx, err := SignNewTx(key, signer, &MonadTx{
			ChainID:   20143,
			Nonce:     3,
			Gas:       21000,
			To:        &to,
			Value:     uint256.NewInt(5),
			GasTipCap: uint256.NewInt(1),
			GasFeeCap: uint256.NewInt(2),
			Sender:    sender,
		})
		if err != nil {
			t.Fatal(err)
		}
		enc, _ := tx.MarshalBinary()
		var dec Transaction
		if err := dec.UnmarshalBinary(enc); err != nil {
			t.Fatal(err)
		}
		if dec.Hash() != tx.Hash() || dec.Hash() != crypto.Keccak256Hash(enc) {
			t.Fatal("hash mismatch")
		}
		from, err := Sender(signer, &dec)
		if err != nil || from != addr {
			t.Fatalf("sender %x err %v", from, err)
		}
	}
	other := common.Address{0x22}
	tx, _ := SignNewTx(key, signer, &MonadTx{ChainID: 20143, Gas: 21000, To: &to, Sender: &other})
	if _, err := Sender(signer, tx); err == nil {
		t.Fatal("SENDER mismatch accepted")
	}
}

// TestBaseTxEncoding checks the Base Transaction hashes.
func TestBaseTxEncoding(t *testing.T) {
	sender, to := common.Address{0xaa}, common.Address{0xbb}
	inner := &BaseTx{
		ChainID:    big.NewInt(84531337),
		Sender:     &sender,
		NonceKey:   new(uint256.Int),
		GasTipCap:  big.NewInt(1),
		GasFeeCap:  big.NewInt(2),
		Gas:        100000,
		Calls:      [][]BaseCall{{{To: &to, Value: uint256.NewInt(7), Data: []byte{1}}}},
		SenderAuth: append(common.Address{1}.Bytes(), make([]byte, 65)...),
	}
	tx := NewTx(inner)
	enc, err := tx.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if enc[0] != BaseTxType || tx.Hash() != crypto.Keccak256Hash(enc) {
		t.Fatal("hash is not keccak(envelope)")
	}
	var dec Transaction
	if err := dec.UnmarshalBinary(enc); err != nil || dec.Hash() != tx.Hash() {
		t.Fatalf("round trip: %v", err)
	}
	if err := dec.BaseTxData().Validate(); err != nil {
		t.Fatal(err)
	}
	if *dec.To() != to || dec.Value().Uint64() != 7 {
		t.Fatal("unexpected to/value")
	}
	// The sender hash excludes the auth fields.
	h := inner.SigningHash(nil)
	inner.SenderAuth = []byte{1}
	if inner.SigningHash(nil) != h {
		t.Fatal("signing hash covers sender_auth")
	}
}
