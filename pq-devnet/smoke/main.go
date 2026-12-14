//go:build smoke && go1.27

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

// Command smoke exercises a running multi-chain PQ devnet image (Frame PQ,
// Base PQ and Monad PQ) and prints a pass/fail table.
//
//	go run -tags smoke ./pq-devnet/smoke
//
// Env: FRAME_RPC, BASE_RPC, MONAD_RPC (default 127.0.0.1:8545-8547),
// CONTAINER (default pq-devnet-mc) to read /snapshot/<chain>/contracts.txt
// with docker exec, or FRAME_CONTRACTS / BASE_CONTRACTS files instead.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

const (
	baseChainID  = 84531337
	monadChainID = 20143
	frameChainID = 1337

	keystoreABI = `[
	  {"type":"function","name":"applySignedAccountChanges","inputs":[{"name":"account","type":"address"},{"name":"batch","type":"tuple","components":[{"name":"channel","type":"uint8"},{"name":"sequence","type":"uint64"},{"name":"changes","type":"tuple[]","components":[{"name":"changeType","type":"uint8"},{"name":"payload","type":"bytes"}]},{"name":"signature","type":"bytes"}]}],"outputs":[]},
	  {"type":"function","name":"getChangeSequences","inputs":[{"name":"account","type":"address"}],"outputs":[{"name":"","type":"tuple","components":[{"name":"multichain","type":"uint64"},{"name":"localEpoch","type":"uint32"},{"name":"localSequence","type":"uint32"}]}]},
	  {"type":"function","name":"getActorConfig","inputs":[{"name":"account","type":"address"},{"name":"actorId","type":"bytes32"}],"outputs":[{"name":"","type":"tuple","components":[{"name":"authenticator","type":"address"},{"name":"expiry","type":"uint48"},{"name":"scope","type":"uint16"}]}]}
	]`

	changeAuthorizeActor = 0
	changeRevokeActor    = 1
)

var (
	funderKey, _ = crypto.HexToECDSA("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
	funder       = crypto.PubkeyToAddress(funderKey.PublicKey)

	keystore        = common.HexToAddress("0x813012Bd8D971928475235BBac6F0488c4A100AC")
	k1Authenticator = common.BytesToAddress([]byte{0x01})
	keystoreABIDef  = mustABI(keystoreABI)

	signedAccountChangesTypehash = crypto.Keccak256Hash([]byte("SignedAccountChangeBatch(address account,uint256 chainId,uint64 sequence,AccountChange[] changes)AccountChange(uint8 changeType,bytes payload)"))
	accountChangeTypehash        = crypto.Keccak256Hash([]byte("AccountChange(uint8 changeType,bytes payload)"))

	baseSigner  = types.LatestSigner(pqConfig(baseChainID, params.PQModeBase))
	monadSigner = types.LatestSigner(pqConfig(monadChainID, params.PQModeMonad))
)

type result struct {
	chain, name string
	err         error
	detail      string
}

type accountChange struct {
	ChangeType uint8
	Payload    []byte
}

type signedAccountChanges struct {
	Channel   uint8
	Sequence  uint64
	Changes   []accountChange
	Signature []byte
}

type rpcClient struct{ url string }

type mldsaKey struct {
	sk *mldsa.PrivateKey
	pk []byte
}

type slhKey struct {
	sk slhdsa.PrivateKey
	pk []byte
}

func main() {
	var results []result
	add := func(chain, name string, detail string, err error) {
		results = append(results, result{chain, name, err, detail})
	}

	frame := &rpcClient{env("FRAME_RPC", "http://127.0.0.1:8545")}
	base := &rpcClient{env("BASE_RPC", "http://127.0.0.1:8546")}
	monad := &rpcClient{env("MONAD_RPC", "http://127.0.0.1:8547")}

	runFrame(frame, add)
	runBase(base, add)
	runMonad(monad, add)

	fmt.Printf("\n%-6s %-58s %-4s %s\n", "CHAIN", "CHECK", "OK", "DETAIL")
	failed := 0
	for _, r := range results {
		ok, detail := "PASS", r.detail
		if r.err != nil {
			ok, detail = "FAIL", r.err.Error()
			failed++
		}
		if len(detail) > 140 {
			detail = detail[:140] + "..."
		}
		fmt.Printf("%-6s %-58s %-4s %s\n", r.chain, r.name, ok, detail)
	}
	fmt.Printf("\n%d checks, %d failed\n", len(results), failed)
	if failed > 0 {
		os.Exit(1)
	}
}

// Frame PQ: chain ID and deployed contracts.
func runFrame(c *rpcClient, add func(string, string, string, error)) {
	add("frame", "eth_chainId = 1337", "", checkChainID(c, frameChainID))
	contracts, err := loadContracts("frame", "FRAME_CONTRACTS")
	if err == nil {
		for _, name := range []string{"Keystore", "MLDSA65Authenticator", "PQEIP7702StatelessDeleGator"} {
			addr, ok := contracts[name]
			if !ok {
				err = fmt.Errorf("%s missing from contracts.txt", name)
				break
			}
			if code, cerr := c.code(addr); cerr != nil || len(code) == 0 {
				err = fmt.Errorf("%s %s has no code (%v)", name, addr, cerr)
				break
			}
		}
	}
	add("frame", "contracts.txt deployed", fmt.Sprintf("%d contracts", len(contracts)), err)
}

// Base PQ: EIP-8130 Base Transactions authenticated by the Keystore.
func runBase(c *rpcClient, add func(string, string, string, error)) {
	if err := checkChainID(c, baseChainID); err != nil {
		add("base", "eth_chainId = 84531337", "", err)
		return
	}
	add("base", "eth_chainId = 84531337", "", nil)
	contracts, err := loadContracts("base", "BASE_CONTRACTS")
	if err != nil {
		add("base", "contracts.txt", "", err)
		return
	}
	mldsaAuth, slhAuth, delegator := contracts["MLDSA65Authenticator"], contracts["SLHDSAAuthenticator"], contracts["EIP7702StatelessDeleGator"]
	if mldsaAuth == (common.Address{}) || slhAuth == (common.Address{}) || delegator == (common.Address{}) {
		add("base", "contracts.txt", "", fmt.Errorf("missing authenticators or delegator: %v", contracts))
		return
	}
	add("base", "contracts.txt", fmt.Sprintf("%d contracts", len(contracts)), nil)

	userKey, _ := crypto.GenerateKey()
	user := crypto.PubkeyToAddress(userKey.PublicKey)
	recipient := common.Address{0x8a, 0x79}
	mk := newMLDSAKey()
	sk := newSLHKey()

	if _, err := fund(c, baseSigner, baseChainID, user, ether(10)); err != nil {
		add("base", "fund user (type 2)", "", err)
		return
	}

	// (a) k1 Base Transaction.
	add(stepResult("base", "(a) k1 0x79 transfer", func() (string, error) {
		hash, err := sendBaseTx(c, user, [][]types.BaseCall{{{To: &recipient, Value: uint256.NewInt(1)}}}, 300_000,
			func(h common.Hash) []byte { return k1Auth(userKey, h) })
		if err != nil {
			return "", err
		}
		return checkBaseTx(c, hash, user)
	}))

	// (b) EIP-7702 delegation plus Keystore AuthorizeActor of the ML-DSA-65 and
	// SLH-DSA keys, signed by the k1 self key.
	add(stepResult("base", "(b) type 4 delegate + AuthorizeActor ML-DSA-65/SLH-DSA", func() (string, error) {
		seq, err := localSequence(c, user)
		if err != nil {
			return "", err
		}
		changes := []accountChange{
			authorizeActor(crypto.Keccak256Hash(mk.pk), mldsaAuth),
			authorizeActor(crypto.Keccak256Hash(sk.pk), slhAuth),
		}
		digest := changesDigest(user, baseChainID, seq, changes)
		data := applyCalldata(user, seq, changes, k1Auth(userKey, digest))

		nonce, err := c.nonce(user)
		if err != nil {
			return "", err
		}
		auth, err := types.SignSetCode(userKey, types.SetCodeAuthorization{
			ChainID: *uint256.NewInt(baseChainID), Address: delegator, Nonce: nonce + 1,
		})
		if err != nil {
			return "", err
		}
		tip, feeCap, err := fees(c)
		if err != nil {
			return "", err
		}
		tx := types.MustSignNewTx(userKey, baseSigner, &types.SetCodeTx{
			ChainID: uint256.NewInt(baseChainID), Nonce: nonce, GasTipCap: uint256.MustFromBig(tip),
			GasFeeCap: uint256.MustFromBig(feeCap), Gas: 2_000_000, To: keystore, Data: data,
			AuthList: []types.SetCodeAuthorization{auth},
		})
		hash, err := c.sendTx(tx)
		if err != nil {
			return "", err
		}
		if _, err := c.waitSuccess(hash); err != nil {
			return "", err
		}
		code, _ := c.code(user)
		if !bytes.Equal(code, types.AddressToEIP7702Delegation(delegator)) {
			return "", fmt.Errorf("user code %x is not a delegation to %s", code, delegator)
		}
		for _, a := range []struct {
			id   common.Hash
			auth common.Address
		}{{crypto.Keccak256Hash(mk.pk), mldsaAuth}, {crypto.Keccak256Hash(sk.pk), slhAuth}} {
			got, err := actorAuthenticator(c, user, a.id)
			if err != nil {
				return "", err
			}
			if got != a.auth {
				return "", fmt.Errorf("actor %s authenticator %s, want %s", a.id, got, a.auth)
			}
		}
		return "tx " + hash.Hex(), nil
	}))

	mldsaSender := func(h common.Hash) []byte { return append(append(mldsaAuth.Bytes(), mk.pk...), mk.sign(h[:])...) }
	slhSender := func(h common.Hash) []byte { return append(append(slhAuth.Bytes(), sk.pk...), sk.sign(h[:])...) }

	// (c) ML-DSA-65 Base Transaction.
	add(stepResult("base", "(c) ML-DSA-65 0x79 transfer", func() (string, error) {
		hash, err := sendBaseTx(c, user, [][]types.BaseCall{{{To: &recipient, Value: uint256.NewInt(2)}}}, 500_000, mldsaSender)
		if err != nil {
			return "", err
		}
		return checkBaseTx(c, hash, user)
	}))

	// SLH-DSA-SHA2-128s Base Transaction.
	add(stepResult("base", "(c') SLH-DSA-SHA2-128s 0x79 transfer", func() (string, error) {
		hash, err := sendBaseTx(c, user, [][]types.BaseCall{{{To: &recipient, Value: uint256.NewInt(3)}}}, 600_000, slhSender)
		if err != nil {
			return "", err
		}
		return checkBaseTx(c, hash, user)
	}))

	// (d) RevokeActor of the k1 self key through an ML-DSA-65 Base
	// Transaction, signed by the ML-DSA-65 actor.
	add(stepResult("base", "(d) RevokeActor self via ML-DSA-65 0x79", func() (string, error) {
		seq, err := localSequence(c, user)
		if err != nil {
			return "", err
		}
		changes := []accountChange{{ChangeType: changeRevokeActor, Payload: common.LeftPadBytes(user.Bytes(), 32)}}
		digest := changesDigest(user, baseChainID, seq, changes)
		data := applyCalldata(user, seq, changes, mldsaSender(digest))
		hash, err := sendBaseTx(c, user, [][]types.BaseCall{{{To: &keystore, Data: data}}}, 2_000_000, mldsaSender)
		if err != nil {
			return "", err
		}
		detail, err := checkBaseTx(c, hash, user)
		if err != nil {
			return "", err
		}
		slot := keystoreAccountStateSlot(user)
		var word hexutil.Bytes
		if err := c.call(&word, "eth_getStorageAt", keystore, slot, "latest"); err != nil {
			return "", err
		}
		if len(word) != 32 || word[15]&1 == 0 {
			return "", fmt.Errorf("REVOKE_DEFAULT_EOA flag not set: %x", []byte(word))
		}
		return detail, nil
	}))

	add(stepResult("base", "(d) type 2 from revoked EOA rejected", func() (string, error) {
		nonce, err := c.nonce(user)
		if err != nil {
			return "", err
		}
		tip, feeCap, err := fees(c)
		if err != nil {
			return "", err
		}
		tx := types.MustSignNewTx(userKey, baseSigner, &types.DynamicFeeTx{
			ChainID: big.NewInt(baseChainID), Nonce: nonce, GasTipCap: tip, GasFeeCap: feeCap, Gas: 300_000,
			To: &recipient, Value: big.NewInt(1),
		})
		if _, err := c.sendTx(tx); err == nil {
			return "", errors.New("type 2 transaction accepted")
		} else {
			return "rejected: " + err.Error(), nil
		}
	}))

	add(stepResult("base", "(d) k1 0x79 from revoked EOA rejected", func() (string, error) {
		_, err := sendBaseTx(c, user, [][]types.BaseCall{{{To: &recipient, Value: uint256.NewInt(1)}}}, 300_000,
			func(h common.Hash) []byte { return k1Auth(userKey, h) })
		if err == nil {
			return "", errors.New("k1 Base Transaction accepted")
		}
		return "rejected: " + err.Error(), nil
	}))

	add(stepResult("base", "(d) ML-DSA-65 0x79 still works", func() (string, error) {
		hash, err := sendBaseTx(c, user, [][]types.BaseCall{{{To: &recipient, Value: uint256.NewInt(4)}}}, 500_000, mldsaSender)
		if err != nil {
			return "", err
		}
		return checkBaseTx(c, hash, user)
	}))
}

// Monad PQ: type 0x40 transactions with FLEX_AUTH and ECDSA, and type 2.
func runMonad(c *rpcClient, add func(string, string, string, error)) {
	if err := checkChainID(c, monadChainID); err != nil {
		add("monad", "eth_chainId = 20143", "", err)
		return
	}
	add("monad", "eth_chainId = 20143", "", nil)
	recipient := common.Address{0x8a, 0x40}

	mk := newMLDSAKey()
	sk := newSLHKey()
	for _, flex := range []struct {
		name   string
		scheme uint8
		pk     []byte
		sign   func([]byte) []byte
	}{
		{"ML-DSA-65 FLEX 0x40 transfer", types.MonadSchemeMLDSA65, mk.pk, mk.sign},
		{"SLH-DSA-SHA2-128s FLEX 0x40 transfer", types.MonadSchemeSLHDSASHA2128s, sk.pk, sk.sign},
	} {
		add(stepResult("monad", flex.name, func() (string, error) {
			sender := types.MonadFlexAddress(flex.scheme, flex.pk)
			if _, err := fund(c, monadSigner, monadChainID, sender, ether(1)); err != nil {
				return "", fmt.Errorf("fund: %w", err)
			}
			tip, feeCap, err := fees(c)
			if err != nil {
				return "", err
			}
			inner := &types.MonadTx{
				ChainID: monadChainID, Nonce: 0, Gas: 300_000, To: &recipient, Value: uint256.NewInt(1),
				GasTipCap: uint256.MustFromBig(tip), GasFeeCap: uint256.MustFromBig(feeCap),
				Flex:   &types.MonadFlexAuth{Scheme: flex.scheme, PP: flex.pk},
				Sender: &sender,
			}
			digest := inner.SigningHash()
			inner.Flex.AuthData = flex.sign(digest[:])
			hash, err := c.sendTx(types.NewTx(inner))
			if err != nil {
				return "", err
			}
			return checkMonadTx(c, hash, sender, true)
		}))
	}

	add(stepResult("monad", "ECDSA 0x40 transfer", func() (string, error) {
		nonce, err := c.nonce(funder)
		if err != nil {
			return "", err
		}
		tip, feeCap, err := fees(c)
		if err != nil {
			return "", err
		}
		tx, err := types.SignNewTx(funderKey, monadSigner, &types.MonadTx{
			ChainID: monadChainID, Nonce: nonce, Gas: 300_000, To: &recipient, Value: uint256.NewInt(1),
			GasTipCap: uint256.MustFromBig(tip), GasFeeCap: uint256.MustFromBig(feeCap),
		})
		if err != nil {
			return "", err
		}
		hash, err := c.sendTx(tx)
		if err != nil {
			return "", err
		}
		return checkMonadTx(c, hash, funder, false)
	}))

	add(stepResult("monad", "type 2 transfer", func() (string, error) {
		hash, err := fund(c, monadSigner, monadChainID, recipient, big.NewInt(1))
		if err != nil {
			return "", err
		}
		return "tx " + hash.Hex(), nil
	}))
}

func stepResult(chain, name string, f func() (string, error)) (string, string, string, error) {
	detail, err := f()
	return chain, name, detail, err
}

func checkChainID(c *rpcClient, want uint64) error {
	var id hexutil.Uint64
	if err := c.call(&id, "eth_chainId"); err != nil {
		return err
	}
	if uint64(id) != want {
		return fmt.Errorf("chain id %d, want %d", id, want)
	}
	return nil
}

// checkBaseTx waits for a successful receipt and checks the RPC JSON.
func checkBaseTx(c *rpcClient, hash common.Hash, sender common.Address) (string, error) {
	receipt, err := c.waitSuccess(hash)
	if err != nil {
		return "", err
	}
	var tx map[string]any
	if err := c.call(&tx, "eth_getTransactionByHash", hash); err != nil {
		return "", err
	}
	if tx["type"] != "0x79" || !strings.EqualFold(fmt.Sprint(tx["from"]), sender.Hex()) || tx["calls"] == nil || tx["senderAuth"] == nil {
		return "", fmt.Errorf("unexpected tx JSON: type=%v from=%v calls=%v", tx["type"], tx["from"], tx["calls"] != nil)
	}
	if receipt["type"] != "0x79" {
		return "", fmt.Errorf("receipt type %v", receipt["type"])
	}
	return fmt.Sprintf("tx %s gasUsed %s", hash.Hex()[:18], receipt["gasUsed"]), nil
}

// checkMonadTx waits for a successful receipt and checks the RPC JSON.
func checkMonadTx(c *rpcClient, hash common.Hash, sender common.Address, flex bool) (string, error) {
	receipt, err := c.waitSuccess(hash)
	if err != nil {
		return "", err
	}
	var tx map[string]any
	if err := c.call(&tx, "eth_getTransactionByHash", hash); err != nil {
		return "", err
	}
	if tx["type"] != "0x40" || !strings.EqualFold(fmt.Sprint(tx["from"]), sender.Hex()) {
		return "", fmt.Errorf("unexpected tx JSON: type=%v from=%v", tx["type"], tx["from"])
	}
	if flex && (tx["scheme"] == nil || tx["r"] != "0x0") {
		return "", fmt.Errorf("unexpected flex tx JSON: scheme=%v r=%v", tx["scheme"], tx["r"])
	}
	return fmt.Sprintf("tx %s gasUsed %s", hash.Hex()[:18], receipt["gasUsed"]), nil
}

// sendBaseTx builds, authenticates and submits a Base Transaction.
func sendBaseTx(c *rpcClient, sender common.Address, calls [][]types.BaseCall, gas uint64, auth func(common.Hash) []byte) (common.Hash, error) {
	nonce, err := c.nonce(sender)
	if err != nil {
		return common.Hash{}, err
	}
	tip, feeCap, err := fees(c)
	if err != nil {
		return common.Hash{}, err
	}
	inner := &types.BaseTx{
		ChainID:       big.NewInt(baseChainID),
		Sender:        &sender,
		NonceKey:      new(uint256.Int),
		NonceSequence: nonce,
		GasTipCap:     tip,
		GasFeeCap:     feeCap,
		Gas:           gas,
		Calls:         calls,
	}
	inner.SenderAuth = auth(inner.SigningHash(nil))
	return c.sendTx(types.NewTx(inner))
}

// fund sends a type 2 transfer from the funder and waits for it.
func fund(c *rpcClient, signer types.Signer, chainID uint64, to common.Address, value *big.Int) (common.Hash, error) {
	nonce, err := c.nonce(funder)
	if err != nil {
		return common.Hash{}, err
	}
	tip, feeCap, err := fees(c)
	if err != nil {
		return common.Hash{}, err
	}
	tx := types.MustSignNewTx(funderKey, signer, &types.DynamicFeeTx{
		ChainID: new(big.Int).SetUint64(chainID), Nonce: nonce, GasTipCap: tip, GasFeeCap: feeCap, Gas: 300_000,
		To: &to, Value: value,
	})
	hash, err := c.sendTx(tx)
	if err != nil {
		return common.Hash{}, err
	}
	_, err = c.waitSuccess(hash)
	return hash, err
}

func fees(c *rpcClient) (tip, feeCap *big.Int, err error) {
	var head struct {
		BaseFee *hexutil.Big `json:"baseFeePerGas"`
	}
	if err := c.call(&head, "eth_getBlockByNumber", "latest", false); err != nil {
		return nil, nil, err
	}
	tip = big.NewInt(params.GWei)
	feeCap = new(big.Int).Add(new(big.Int).Mul(head.BaseFee.ToInt(), big.NewInt(2)), tip)
	return tip, feeCap, nil
}

// k1Auth is a Keystore sender_auth for the native secp256k1 authenticator:
// address(1) || r || s || v with v in {27, 28}.
func k1Auth(key *ecdsa.PrivateKey, hash common.Hash) []byte {
	sig, err := crypto.Sign(hash[:], key)
	if err != nil {
		panic(err)
	}
	sig[64] += 27
	return append(k1Authenticator.Bytes(), sig...)
}

func authorizeActor(actorID common.Hash, authenticator common.Address) accountChange {
	// abi.encode(bytes32 actorId, (address authenticator, uint48 expiry, uint16 scope) cfg, bytes policyData)
	payload := make([]byte, 0, 32*6)
	payload = append(payload, actorID.Bytes()...)
	payload = append(payload, common.LeftPadBytes(authenticator.Bytes(), 32)...)
	payload = append(payload, make([]byte, 64)...)                        // expiry, scope
	payload = append(payload, common.LeftPadBytes([]byte{5 * 32}, 32)...) // policyData offset
	payload = append(payload, make([]byte, 32)...)                        // policyData length
	return accountChange{ChangeType: changeAuthorizeActor, Payload: payload}
}

// changesDigest mirrors Keystore._changesDigest for the local channel.
func changesDigest(account common.Address, chainID uint64, sequence uint64, changes []accountChange) common.Hash {
	var hashes []byte
	for _, ch := range changes {
		hashes = append(hashes, crypto.Keccak256(
			accountChangeTypehash.Bytes(),
			common.LeftPadBytes([]byte{ch.ChangeType}, 32),
			crypto.Keccak256(ch.Payload),
		)...)
	}
	return crypto.Keccak256Hash(
		signedAccountChangesTypehash.Bytes(),
		common.LeftPadBytes(account.Bytes(), 32),
		common.LeftPadBytes(new(big.Int).SetUint64(chainID).Bytes(), 32),
		common.LeftPadBytes(new(big.Int).SetUint64(sequence).Bytes(), 32),
		crypto.Keccak256(hashes),
	)
}

func applyCalldata(account common.Address, sequence uint64, changes []accountChange, signature []byte) []byte {
	data, err := keystoreABIDef.Pack("applySignedAccountChanges", account, signedAccountChanges{
		Channel: 0, Sequence: sequence, Changes: changes, Signature: signature,
	})
	if err != nil {
		panic(err)
	}
	return data
}

// localSequence returns the local channel word localEpoch << 32 | localSequence.
func localSequence(c *rpcClient, account common.Address) (uint64, error) {
	out, err := c.ethCall(keystore, mustPack("getChangeSequences", account))
	if err != nil {
		return 0, err
	}
	if len(out) != 96 {
		return 0, fmt.Errorf("getChangeSequences returned %d bytes", len(out))
	}
	epoch := new(big.Int).SetBytes(out[32:64]).Uint64()
	seq := new(big.Int).SetBytes(out[64:96]).Uint64()
	return epoch<<32 | seq, nil
}

func actorAuthenticator(c *rpcClient, account common.Address, actorID common.Hash) (common.Address, error) {
	out, err := c.ethCall(keystore, mustPack("getActorConfig", account, actorID))
	if err != nil {
		return common.Address{}, err
	}
	if len(out) < 32 {
		return common.Address{}, fmt.Errorf("getActorConfig returned %d bytes", len(out))
	}
	return common.BytesToAddress(out[:32]), nil
}

func keystoreAccountStateSlot(account common.Address) common.Hash {
	return crypto.Keccak256Hash(common.LeftPadBytes(account.Bytes(), 32), common.LeftPadBytes([]byte{1}, 32))
}

func newMLDSAKey() *mldsaKey {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		panic(err)
	}
	return &mldsaKey{sk: sk, pk: sk.PublicKey().Bytes()}
}

func (k *mldsaKey) sign(msg []byte) []byte {
	sig, err := k.sk.Sign(nil, msg, nil)
	if err != nil {
		panic(err)
	}
	return sig
}

func newSLHKey() *slhKey {
	pk, sk, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
	if err != nil {
		panic(err)
	}
	enc, err := pk.MarshalBinary()
	if err != nil {
		panic(err)
	}
	return &slhKey{sk: sk, pk: enc}
}

func (k *slhKey) sign(msg []byte) []byte {
	sig, err := slhdsa.SignRandomized(&k.sk, rand.Reader, slhdsa.NewMessage(msg), nil)
	if err != nil {
		panic(err)
	}
	return sig
}

// loadContracts reads "<Name> <address>" lines of /snapshot/<chain>/contracts.txt.
func loadContracts(chain, envVar string) (map[string]common.Address, error) {
	var raw []byte
	var err error
	if path := os.Getenv(envVar); path != "" {
		raw, err = os.ReadFile(path)
	} else {
		raw, err = exec.Command("docker", "exec", env("CONTAINER", "pq-devnet-mc"), "cat", "/snapshot/"+chain+"/contracts.txt").Output()
	}
	if err != nil {
		return nil, fmt.Errorf("read %s contracts.txt: %w", chain, err)
	}
	contracts := make(map[string]common.Address)
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && common.IsHexAddress(fields[1]) {
			contracts[fields[0]] = common.HexToAddress(fields[1])
		}
	}
	return contracts, nil
}

func (c *rpcClient) call(out any, method string, args ...any) error {
	if args == nil {
		args = []any{}
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": args})
	resp, err := http.Post(c.url, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var msg struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&msg); err != nil {
		return err
	}
	if msg.Error != nil {
		return errors.New(msg.Error.Message)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(msg.Result, out)
}

func (c *rpcClient) sendTx(tx *types.Transaction) (common.Hash, error) {
	enc, err := tx.MarshalBinary()
	if err != nil {
		return common.Hash{}, err
	}
	var hash common.Hash
	if err := c.call(&hash, "eth_sendRawTransaction", hexutil.Bytes(enc)); err != nil {
		return common.Hash{}, err
	}
	if hash != tx.Hash() {
		return hash, fmt.Errorf("node hash %s, local hash %s", hash, tx.Hash())
	}
	return hash, nil
}

func (c *rpcClient) waitSuccess(hash common.Hash) (map[string]any, error) {
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		var receipt map[string]any
		if err := c.call(&receipt, "eth_getTransactionReceipt", hash); err != nil {
			return nil, err
		}
		if receipt != nil {
			if receipt["status"] != "0x1" {
				return receipt, fmt.Errorf("tx %s failed (gasUsed %v)", hash.Hex(), receipt["gasUsed"])
			}
			return receipt, nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return nil, fmt.Errorf("tx %s not mined", hash.Hex())
}

func (c *rpcClient) nonce(addr common.Address) (uint64, error) {
	var n hexutil.Uint64
	err := c.call(&n, "eth_getTransactionCount", addr, "pending")
	return uint64(n), err
}

func (c *rpcClient) code(addr common.Address) ([]byte, error) {
	var code hexutil.Bytes
	err := c.call(&code, "eth_getCode", addr, "latest")
	return code, err
}

func (c *rpcClient) ethCall(to common.Address, data []byte) ([]byte, error) {
	var out hexutil.Bytes
	err := c.call(&out, "eth_call", map[string]any{"to": to, "data": hexutil.Bytes(data)}, "latest")
	return out, err
}

func pqConfig(chainID uint64, mode string) *params.ChainConfig {
	return &params.ChainConfig{
		ChainID:     new(big.Int).SetUint64(chainID),
		LondonBlock: big.NewInt(0),
		CancunTime:  new(uint64),
		PragueTime:  new(uint64),
		PQMode:      mode,
	}
}

func mustABI(def string) abi.ABI {
	parsed, err := abi.JSON(strings.NewReader(def))
	if err != nil {
		panic(err)
	}
	return parsed
}

func mustPack(method string, args ...any) []byte {
	data, err := keystoreABIDef.Pack(method, args...)
	if err != nil {
		panic(err)
	}
	return data
}

func ether(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), big.NewInt(params.Ether)) }

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
