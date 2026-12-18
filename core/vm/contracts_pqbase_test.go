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
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/params"
)

// TestPQCallablePrecompiles checks that the callable PQ verifier precompiles
// are active in the "base" and "frame" PQ modes only, and that the frame mode
// keeps the Bogota set.
func TestPQCallablePrecompiles(t *testing.T) {
	callable := []common.Address{params.LeanSphincsPrecompileAddress, params.MLDSA65PrecompileAddress, params.SLHDSASHA2128sPrecompileAddress}
	for _, tc := range []struct {
		name  string
		rules params.Rules
		want  bool
	}{
		{"bogota", params.Rules{IsOsaka: true, IsBogota: true}, false},
		{"frame", params.Rules{IsOsaka: true, IsBogota: true, IsPQFrame: true}, true},
		{"base", params.Rules{IsOsaka: true, IsPQBase: true}, true},
		{"osaka", params.Rules{IsOsaka: true}, false},
	} {
		contracts := ActivePrecompiledContracts(tc.rules)
		addrs := ActivePrecompiles(tc.rules)
		for _, addr := range callable {
			if _, ok := contracts[addr]; ok != tc.want {
				t.Fatalf("%s: %v active = %v, want %v", tc.name, addr, ok, tc.want)
			}
			if slices.Contains(addrs, addr) != tc.want {
				t.Fatalf("%s: ActivePrecompiles has %v = %v, want %v", tc.name, addr, !tc.want, tc.want)
			}
		}
	}
	frame := ActivePrecompiledContracts(params.Rules{IsOsaka: true, IsBogota: true, IsPQFrame: true})
	for addr := range precompiledContractsBogota {
		if _, ok := frame[addr]; !ok {
			t.Fatalf("frame mode lacks Bogota precompile %x", addr)
		}
	}
	out, err := frame[params.MLDSA65PrecompileAddress].Run(make([]byte, 96))
	if err != nil || len(out) != 32 || out[31] != 0 {
		t.Fatalf("invalid signature: out %x err %v", out, err)
	}
}
