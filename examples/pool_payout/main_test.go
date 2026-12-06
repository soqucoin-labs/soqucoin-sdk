package main

import (
	"errors"
	"fmt"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// The selection is stopped at inputsUnderBound so that the batch builder never
// refuses a batch the run registered: that many inputs build, and one more is
// refused with tx.ErrTooHeavy.
func TestInputsUnderBoundIsWhatTheBatchBuilderTakes(t *testing.T) {
	spk := tx.ScriptP2WPKH(make([]byte, 32))
	coins := func(n int) []types.UTXO {
		in := make([]types.UTXO, n)
		for i := range in {
			in[i] = types.UTXO{
				TxID:  fmt.Sprintf("%060d%04d", 0, i),
				Vout:  uint32(i),
				Value: 1_000 * types.ShorsPerSOQ,
				// A mainnet v1 address; the builders take its network from it.
				Address: "sq1pa3n373z2lgva3m53nssuwm7jl0dz697uzul7wh55ct7maf00xe4s2m80fs",
			}
		}
		return in
	}
	for _, payees := range []int{1, 100, 251, 252, 500} {
		outputs := make([]tx.TxOutput, payees)
		for i := range outputs {
			outputs[i] = tx.TxOutput{Value: tx.MinPaymentValue(spk), ScriptPubKey: spk}
		}
		n := inputsUnderBound(payees)
		if _, err := tx.BuildBatchTransaction(coins(n), outputs, spk, types.RecommendedFeeRate); err != nil {
			t.Fatalf("%d payees, %d inputs: %v", payees, n, err)
		}
		if _, err := tx.BuildBatchTransaction(coins(n+1), outputs, spk, types.RecommendedFeeRate); !errors.Is(err, tx.ErrTooHeavy) {
			t.Fatalf("%d payees, %d inputs: err = %v, want tx.ErrTooHeavy", payees, n+1, err)
		}
		if err := batchFits(n, payees); err != nil {
			t.Fatalf("%d payees, %d inputs: %v", payees, n, err)
		}
		if err := batchFits(n+1, payees); !errors.Is(err, rpc.ErrTransient) {
			t.Fatalf("%d payees, %d inputs: err = %v, want rpc.ErrTransient", payees, n+1, err)
		}
		t.Logf("%d payees: %d inputs", payees, n)
	}
}
