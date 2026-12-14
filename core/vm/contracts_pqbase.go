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
	"maps"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/params"
)

// precompiledContractsPQBase is the Osaka set plus the PQ signature verifiers
// as callable precompiles, active in the "base" PQ mode.
var (
	precompiledContractsPQBase = maps.Clone(PrecompiledContractsOsaka)
	precompiledAddressesPQBase []common.Address
)

func init() {
	for addr, v := range map[common.Address]ProtocolVerifier{
		params.LeanSphincsVerifierAddress:    {Gas: params.LeanSphincsVerifierGas, Verify: leanSphincsVerifier},
		params.MLDSA65VerifierAddress:        {Gas: params.MLDSA65VerifierGas, Verify: mldsa65Verifier},
		params.SLHDSASHA2128sVerifierAddress: {Gas: params.SLHDSASHA2128sVerifierGas, Verify: slhdsaSHA2128sVerifier},
	} {
		precompiledContractsPQBase[addr] = &pqVerifierPrecompile{verifier: v}
	}
	for k := range precompiledContractsPQBase {
		precompiledAddressesPQBase = append(precompiledAddressesPQBase, k)
	}
}

// pqVerifierPrecompile exposes a PQ protocol verifier as a precompile: on the
// input key || msg || proof it returns a 32-byte word 1 if the signature is
// valid and 0 otherwise, and never reverts.
type pqVerifierPrecompile struct {
	verifier ProtocolVerifier
}

func (p *pqVerifierPrecompile) RequiredGas(input []byte) uint64 { return p.verifier.Gas }

func (p *pqVerifierPrecompile) Run(input []byte) ([]byte, error) {
	out := make([]byte, 32)
	if p.verifier.Verify(input) {
		out[31] = 1
	}
	return out, nil
}

func (p *pqVerifierPrecompile) Name() string { return "PQ_VERIFIER" }
