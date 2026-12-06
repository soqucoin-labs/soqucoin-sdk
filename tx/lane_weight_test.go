// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package tx

import (
	"errors"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/types"
	"github.com/soqucoin-labs/soqucoin-sdk/utxo"
)

// laneWeight is the weight block assembly counts for a transaction in the
// standard lane: four times its virtual size.
func laneWeight(t *Transaction) int64 { return 4 * t.VSize() }

// Every builder returns a transaction that fits in half the standard lane of a
// default 2.7.0 block producer. With one input more than that holds, it
// refuses with ErrTooHeavy: such a transaction is relayed, and a default
// producer leaves it out while the lane is taken, or always when it is heavier
// than the lane.
func TestBuildersRefuseATransactionOverTheLaneBound(t *testing.T) {
	to := ScriptP2WPKH(hash32(0x02))
	change := ScriptP2WPKH(hash32(0x03))
	v7 := ScriptV7USDSOQHolding(hash32(0x07))
	v7Change := ScriptV7USDSOQHolding(hash32(0x08))
	coins := func(n int) []types.UTXO {
		in := make([]types.UTXO, n)
		for i := range in {
			in[i] = realUTXO(t, 0x10, uint32(i), 10*types.ShorsPerSOQ)
		}
		return in
	}
	asset := []types.UTXO{realUTXO(t, 0x20, 0, 9_000_000_000)}
	rate := types.RecommendedFeeRate
	cases := []struct {
		name  string
		fits  int // the most inputs of 10 SOQ the builder takes
		build func([]types.UTXO) (*Transaction, error)
	}{
		{"payment with change", utxo.MaxInputsPerTX, func(in []types.UTXO) (*Transaction, error) {
			return BuildSendTransaction(in, to, types.ShorsPerSOQ, change, rate)
		}},
		{"sweep", 25, func(in []types.UTXO) (*Transaction, error) {
			return BuildSweepTransaction(in, to, rate)
		}},
		{"batch of one payee", 25, func(in []types.UTXO) (*Transaction, error) {
			return BuildBatchTransaction(in, batchOutputs(1, types.ShorsPerSOQ), change, rate)
		}},
		{"batch of 100 payees", 21, func(in []types.UTXO) (*Transaction, error) {
			return BuildBatchTransaction(in, batchOutputs(100, 1_000_000), change, rate)
		}},
		{"batch of MaxBatchOutputs payees", 3, func(in []types.UTXO) (*Transaction, error) {
			return BuildBatchTransaction(in, batchOutputs(MaxBatchOutputs, 1_000_000), change, rate)
		}},
		{"USDSOQ mint", 25, func(in []types.UTXO) (*Transaction, error) {
			return BuildMintUSDSOQTransaction(in, v7, 1_000_000_000, change, hash32(0x05), rate)
		}},
		{"USDSOQ send, one asset input", 24, func(in []types.UTXO) (*Transaction, error) {
			return BuildSendUSDSOQTransaction(asset, in, v7, 1_000_000_000, v7Change, change, rate)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			built, err := c.build(coins(c.fits))
			if err != nil {
				t.Fatalf("%d inputs refused: %v", c.fits, err)
			}
			if w := laneWeight(built); w > MaxTxLaneWeight {
				t.Fatalf("%d inputs built at a lane weight of %d, over MaxTxLaneWeight %d", c.fits, w, MaxTxLaneWeight)
			}
			if _, err := c.build(coins(c.fits + 1)); !errors.Is(err, ErrTooHeavy) {
				t.Fatalf("%d inputs: err = %v, want ErrTooHeavy", c.fits+1, err)
			}
		})
	}
}

// The selector stops at the most inputs a payment with change can carry under
// the bound, so a selection it returns never reaches the refusal above.
func TestTheSelectorsCapIsTheLaneBoundOfAPayment(t *testing.T) {
	to := ScriptP2WPKH(hash32(0x02))
	change := ScriptP2WPKH(hash32(0x03))
	var in []types.UTXO
	for i := range utxo.MaxInputsPerTX + 1 {
		in = append(in, realUTXO(t, 0x10, uint32(i), 10*types.ShorsPerSOQ))
	}
	if _, err := BuildSendTransaction(in[:utxo.MaxInputsPerTX], to, types.ShorsPerSOQ, change, types.RecommendedFeeRate); err != nil {
		t.Fatalf("utxo.MaxInputsPerTX inputs refused: %v", err)
	}
	if _, err := BuildSendTransaction(in, to, types.ShorsPerSOQ, change, types.RecommendedFeeRate); !errors.Is(err, ErrTooHeavy) {
		t.Fatalf("utxo.MaxInputsPerTX + 1 inputs: err = %v, want ErrTooHeavy", err)
	}
}
