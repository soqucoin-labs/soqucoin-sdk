// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package htlc

import (
	"context"
	"errors"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// A party that names no value lines waits 288 confirmations for any amount:
// the depth the node itself enforces (types.MaxReorgDepth). A funding below
// it is refused by Audit and by Claim before anything is signed, whatever the
// amount.
func TestTermsWithNoLinesWait288ConfirmationsForEveryAmount(t *testing.T) {
	for _, amount := range []int64{MinAmount, types.ShorsPerSOQ, 100 * types.ShorsPerSOQ, 5_000 * types.ShorsPerSOQ} {
		b := newBench(t)
		b.terms = Terms{Params: b.p, Amount: amount}
		for name := range b.node.info.ActivationHeights {
			b.node.info.ActivationHeights[name] = 0
		}
		b.node.out.Value = amount
		b.node.out.Confirmations = types.MaxReorgDepth - 1
		ctx := context.Background()
		if _, err := Audit(ctx, b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, 1); !errors.Is(err, ErrShallow) {
			t.Errorf("Audit of %d shors at 287 confirmations with no lines: got %v, want ErrShallow", amount, err)
		}
		if _, err := Claim(ctx, b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, b.preimage,
			Spend{PayToAddress: b.payee.addr, FeeRate: testFeeRate}, 1, b.keep); !errors.Is(err, ErrShallow) {
			t.Errorf("Claim of %d shors at 287 confirmations with no lines: got %v, want ErrShallow", amount, err)
		}
		b.quiet(t, "a claim below 288 confirmations")
	}
}
