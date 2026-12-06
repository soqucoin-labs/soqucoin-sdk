// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package htlc

import (
	"context"
	"errors"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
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

// The two ceilings. Without Bulk a claim and a refund keep the limits of
// package tx, and an estimate above them is held to tx.MaxFeeRateShorsPerVB.
// With Bulk they may pay up to BulkFeeRate: a claim of a lock height from
// 32,768 is 1,676 virtual bytes with the margin in its largest relayed form,
// so it pays at most 16.76 SOQ, and a refund 16.67 SOQ.
func TestSwapSpendsMayPayTheBulkRateOnlyWhenAsked(t *testing.T) {
	ctx := context.Background()
	const value = 20 * types.ShorsPerSOQ
	claim := func(rate int64, bulk bool, estimate int64) (*tx.Transaction, *bench, error) {
		b := newBench(t)
		b.node.out.Value = value
		b.node.estimate = rpc.FeeEstimate{NodeRate: estimate, Rate: min(estimate, tx.MaxFeeRateShorsPerVB), Blocks: 2}
		tr, err := Claim(ctx, b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, b.preimage,
			Spend{PayToAddress: b.payee.addr, FeeRate: rate, Bulk: bulk}, 1, b.keep)
		return tr, b, err
	}
	refund := func(rate int64, bulk bool) (*tx.Transaction, error) {
		b := newBench(t)
		b.node.out.Value = value
		b.node.info.Blocks, b.node.info.Headers = testLockHeight, testLockHeight
		return Refund(ctx, b.node, b.party(b.payer), b.p, b.funded.TxID, b.funded.Vout,
			Spend{PayToAddress: b.payer.addr, FeeRate: rate, Bulk: bulk}, b.keep)
	}
	fee := func(tr *tx.Transaction) int64 { return value - tr.Outputs[0].Value }

	if tr, b, err := claim(BulkFeeRate, true, 0); err != nil || fee(tr) != 1_676_000_000 {
		t.Errorf("a claim at BulkFeeRate with Bulk: got %v, want a fee of 1,676,000,000", err)
	} else if b.node.targets != nil {
		t.Errorf("a claim at a rate given asked the node for an estimate at %v", b.node.targets)
	}
	if tr, err := refund(BulkFeeRate, true); err != nil || fee(tr) != 1_667_000_000 {
		t.Errorf("a refund at BulkFeeRate with Bulk: got %v, want a fee of 1,667,000,000", err)
	}
	for _, c := range []struct {
		name string
		rate int64
		bulk bool
	}{
		{"one shor a vB above BulkFeeRate with Bulk", BulkFeeRate + 1, true},
		{"one shor a vB above tx.MaxFeeRateShorsPerVB without Bulk", tx.MaxFeeRateShorsPerVB + 1, false},
	} {
		if _, b, err := claim(c.rate, c.bulk, 0); !errors.Is(err, tx.ErrFeeTooHigh) {
			t.Errorf("a claim at %s: got %v, want tx.ErrFeeTooHigh", c.name, err)
		} else {
			b.quiet(t, "a claim above its ceiling")
		}
		if _, err := refund(c.rate, c.bulk); !errors.Is(err, tx.ErrFeeTooHigh) {
			t.Errorf("a refund at %s: got %v, want tx.ErrFeeTooHigh", c.name, err)
		}
	}

	// An estimate is held to the ceiling in force.
	for _, c := range []struct {
		name           string
		estimate, want int64
		bulk           bool
	}{
		{"an estimate above tx.MaxFeeRateShorsPerVB without Bulk", 300_000, tx.MaxFeeRateShorsPerVB, false},
		{"the same estimate with Bulk", 300_000, 300_000, true},
		{"an estimate above BulkFeeRate with Bulk", 5 * BulkFeeRate, BulkFeeRate, true},
	} {
		tr, b, err := claim(0, c.bulk, c.estimate)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got, want := fee(tr), largestForm(tr).EstimateFee(c.want); got != want {
			t.Errorf("%s: the claim pays %d, want %d at %d shors a vB", c.name, got, want, c.want)
		}
		if len(b.node.targets) != 1 || b.node.targets[0] != 2 {
			t.Errorf("%s: estimate targets asked %v, want one at 2 blocks", c.name, b.node.targets)
		}
	}

	// The estimate's error is the step's, before anything is signed.
	b := newBench(t)
	b.node.estimateErr = rpc.ErrTransient
	if _, err := Claim(ctx, b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, b.preimage,
		Spend{PayToAddress: b.payee.addr}, 1, b.keep); !errors.Is(err, rpc.ErrTransient) {
		t.Errorf("a claim whose estimate fails: got %v, want the node's error", err)
	}
	b.quiet(t, "a claim whose estimate fails")
}

// Payments, the funding and the exported builders keep the limits of package
// tx: none takes BulkFeeRate, and Fund holds an estimate to them.
func TestEveryOtherBuilderKeepsThePackageCaps(t *testing.T) {
	b := newBench(t)
	above := tx.MaxFeeRateShorsPerVB + 1
	f := b.funding()
	if _, err := tx.BuildSendTransaction(f.Inputs, append([]byte{0x51, 0x20}, b.payee.kh[:]...), testFundedValue, append([]byte{0x51, 0x20}, b.payer.kh[:]...), above); !errors.Is(err, tx.ErrFeeTooHigh) {
		t.Errorf("a payment above tx.MaxFeeRateShorsPerVB: got %v, want tx.ErrFeeTooHigh", err)
	}
	if _, err := BuildFunding(b.p, f.Inputs, testFundedValue, b.payer.addr, above); !errors.Is(err, tx.ErrFeeTooHigh) {
		t.Errorf("a funding above tx.MaxFeeRateShorsPerVB: got %v, want tx.ErrFeeTooHigh", err)
	}
	if _, err := BuildClaim(b.p, b.funded, b.preimage, b.payee.addr, above, b.m, b.payee.addr); !errors.Is(err, tx.ErrFeeTooHigh) {
		t.Errorf("BuildClaim above tx.MaxFeeRateShorsPerVB: got %v, want tx.ErrFeeTooHigh", err)
	}
	if _, err := BuildRefund(b.p, b.funded, b.payer.addr, above, b.m, b.payer.addr); !errors.Is(err, tx.ErrFeeTooHigh) {
		t.Errorf("BuildRefund above tx.MaxFeeRateShorsPerVB: got %v, want tx.ErrFeeTooHigh", err)
	}

	b.node.estimate = rpc.FeeEstimate{NodeRate: 300_000, Rate: tx.MaxFeeRateShorsPerVB, Clamped: true, Blocks: 2}
	f.FeeRate = 0
	_, funding, err := Fund(context.Background(), b.node, b.party(b.payer), b.terms, f, b.keep)
	if err != nil {
		t.Fatal(err)
	}
	paid := f.Inputs[0].Value
	for _, o := range funding.Outputs {
		paid -= o.Value
	}
	if paid > tx.MaxFeeShors || paid != funding.EstimateFee(tx.MaxFeeRateShorsPerVB) {
		t.Errorf("a funding at an estimate of 300,000: pays %d, want %d at tx.MaxFeeRateShorsPerVB", paid, funding.EstimateFee(tx.MaxFeeRateShorsPerVB))
	}
}
