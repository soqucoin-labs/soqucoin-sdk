// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package htlc

import (
	"context"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// A claim or a refund asked at no rate pays the rate the node's estimate
// gives at the time it is sent, never below types.RecommendedFeeRate. A lane
// bid one step above the fixed default rate holds a claim at that rate out of
// a default producer's blocks; the estimate prices that lane (node
// src/rpc/mining.cpp, estimatesmartfee).
func TestASpendAskedAtNoRatePaysTheNodesEstimate(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name     string
		estimate rpc.FeeEstimate
		want     int64
	}{
		{"an estimate above the floor", rpc.FeeEstimate{Rate: 1_010, NodeRate: 1_010, Blocks: 2}, 1_010},
		{"an estimate of a full lane", rpc.FeeEstimate{Rate: 25_000, NodeRate: 25_000, Blocks: 2}, 25_000},
		{"an estimate below the floor", rpc.FeeEstimate{Rate: types.RecommendedFeeRate, NodeRate: 400, Blocks: 2, Clamped: true}, types.RecommendedFeeRate},
		{"no estimate", rpc.FeeEstimate{Rate: types.RecommendedFeeRate, Fallback: true}, types.RecommendedFeeRate},
	} {
		b := newBench(t)
		b.node.estimate = c.estimate
		claim, err := Claim(ctx, b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, b.preimage,
			Spend{PayToAddress: b.payee.addr}, 1, b.keep)
		if err != nil {
			t.Fatalf("%s: claim at no rate: %v", c.name, err)
		}
		if fee, want := testFundedValue-claim.Outputs[0].Value, largestForm(claim).EstimateFee(c.want); fee != want {
			t.Errorf("%s: the claim pays %d, want %d at %d shors a vB", c.name, fee, want, c.want)
		}

		b = newBench(t)
		b.node.estimate = c.estimate
		b.node.info.Blocks, b.node.info.Headers = testLockHeight, testLockHeight
		refund, err := Refund(ctx, b.node, b.party(b.payer), b.p, b.funded.TxID, b.funded.Vout, Spend{PayToAddress: b.payer.addr}, b.keep)
		if err != nil {
			t.Fatalf("%s: refund at no rate: %v", c.name, err)
		}
		if fee, want := testFundedValue-refund.Outputs[0].Value, largestForm(refund).EstimateFee(c.want); fee != want {
			t.Errorf("%s: the refund pays %d, want %d at %d shors a vB", c.name, fee, want, c.want)
		}

		b = newBench(t)
		b.node.estimate = c.estimate
		f := b.funding()
		f.FeeRate = 0
		_, funding, err := Fund(ctx, b.node, b.party(b.payer), b.terms, f, b.keep)
		if err != nil {
			t.Fatalf("%s: funding at no rate: %v", c.name, err)
		}
		var paid int64 = f.Inputs[0].Value
		for _, o := range funding.Outputs {
			paid -= o.Value
		}
		if want := funding.EstimateFee(c.want); paid != want {
			t.Errorf("%s: the funding pays %d, want %d at %d shors a vB", c.name, paid, want, c.want)
		}
	}
}
