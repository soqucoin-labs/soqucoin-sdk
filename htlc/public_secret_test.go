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

// Phase D's lost leg: a payee whose claim the lane held out until the margin
// was gone, with its secret already public, was refused by Claim and lost the
// leg to the payer's refund. ClaimPublicSecret sends for that payee while the
// output is unspent: inside the margin, at the lock height and past it.
func TestAPayeeWithAPublicSecretSendsInsideTheMargin(t *testing.T) {
	ctx := context.Background()
	for _, tip := range []int64{
		testLockHeight - testDepth - DefaultInclusion + 1, // one block inside the margin
		testLockHeight - testDepth,
		testLockHeight - 1,
		testLockHeight,
		testLockHeight + 50,
	} {
		b := newBench(t)
		b.node.info.Blocks, b.node.info.Headers = tip, tip
		s := Spend{PayToAddress: b.payee.addr, FeeRate: testFeeRate}
		if _, err := Claim(ctx, b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, b.preimage, s, DefaultInclusion, b.keep); !errors.Is(err, ErrLockTooNear) {
			t.Fatalf("tip %d: Claim got %v, want ErrLockTooNear: the secret is private for Claim", tip, err)
		}
		b.quiet(t, "Claim inside the margin")

		claim, err := ClaimPublicSecret(ctx, b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, b.preimage, s, b.keep)
		if err != nil {
			t.Fatalf("tip %d (lock height %d): %v", tip, testLockHeight, err)
		}
		if err := VerifySpend(claim, b.p, testFundedValue); err != nil {
			t.Fatalf("tip %d: the claim does not verify: %v", tip, err)
		}
		if len(b.record) != 1 || len(b.node.sent) != 1 || b.node.sent[0] != claim.SerializeHex() {
			t.Errorf("tip %d: %d records and %d broadcasts, want the claim recorded and sent once", tip, len(b.record), len(b.node.sent))
		}
	}
}

// Past the lock height the payer's refund may already wait in the mempool.
// It signals replacement, so the payee's claim replaces it: ClaimPublicSecret
// reads the output from the blocks alone, and a spend the mempool holds does
// not stop it. Claim reads the mempool too and refuses.
func TestAPayeeWithAPublicSecretSendsOverAWaitingRefund(t *testing.T) {
	ctx := context.Background()
	b := newBench(t)
	b.node.info.Blocks, b.node.info.Headers = testLockHeight+1, testLockHeight+1
	b.node.mempoolSpends = true
	s := Spend{PayToAddress: b.payee.addr, FeeRate: testFeeRate}
	claim, err := ClaimPublicSecret(ctx, b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, b.preimage, s, b.keep)
	if err != nil {
		t.Fatalf("a public-secret claim over a refund in the mempool: %v", err)
	}
	if len(b.node.sent) != 1 || b.node.sent[0] != claim.SerializeHex() {
		t.Errorf("%d broadcasts, want the claim", len(b.node.sent))
	}
	if len(b.node.withMempool) != 1 || b.node.withMempool[0] {
		t.Errorf("the output was read with the mempool %v, want once from the blocks alone", b.node.withMempool)
	}

	b = newBench(t)
	b.node.info.Blocks, b.node.info.Headers = testLockHeight-testDepth-DefaultInclusion, testLockHeight-testDepth-DefaultInclusion
	b.node.mempoolSpends = true
	if _, err := Claim(ctx, b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, b.preimage, s, DefaultInclusion, b.keep); !errors.Is(err, ErrNotFunded) {
		t.Errorf("Claim with a spend in the mempool: got %v, want ErrNotFunded", err)
	}
	b.quiet(t, "Claim with a spend in the mempool")
}

// ClaimPublicSecret keeps every check of Claim but the margin, each before the
// signer: the output unspent in a block, its script, value and depth, the
// party, the secret and the destination.
func TestClaimPublicSecretRefusesBeforeTheSignerIsAsked(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name  string
		setup func(b *bench) (Party, [32]byte)
		want  error
	}{
		{"an output a block spends", func(b *bench) (Party, [32]byte) {
			b.node.out = nil
			return b.party(b.payee), b.preimage
		}, ErrNotFunded},
		{"an output below the depth", func(b *bench) (Party, [32]byte) {
			b.node.out.Confirmations = testDepth - 1
			return b.party(b.payee), b.preimage
		}, ErrShallow},
		{"an output of less than the amount", func(b *bench) (Party, [32]byte) {
			b.node.out.Value = testFundedValue - 1
			return b.party(b.payee), b.preimage
		}, ErrFundedOutput},
		{"another secret", func(b *bench) (Party, [32]byte) {
			p := b.preimage
			p[0] ^= 1
			return b.party(b.payee), p
		}, ErrPreimage},
		{"the payer", func(b *bench) (Party, [32]byte) { return b.party(b.payer), b.preimage }, ErrWrongKey},
		{"a node on another chain", func(b *bench) (Party, [32]byte) {
			b.node.info.Chain = "stagenet"
			return b.party(b.payee), b.preimage
		}, rpc.ErrWrongChain},
	} {
		b := newBench(t)
		b.node.info.Blocks, b.node.info.Headers = testLockHeight+1, testLockHeight+1
		party, preimage := c.setup(b)
		got, err := ClaimPublicSecret(ctx, b.node, party, b.terms, b.funded.TxID, b.funded.Vout, preimage,
			Spend{PayToAddress: b.payee.addr, FeeRate: testFeeRate}, b.keep)
		if !errors.Is(err, c.want) || got != nil {
			t.Errorf("%s: got %v (transaction returned: %v), want %v", c.name, err, got != nil, c.want)
		}
		b.quiet(t, c.name)
	}
}

// Within the inclusion a raise of a claim at no rate pays the node's
// estimate, then BulkFeeRate in the last BulkBlocks blocks before the claim
// would lie less than the depth below the lock height, and past it. A rate
// the caller gives is paid as given. A refund has no margin and is raised at
// the estimate.
func TestARaiseAtNoRatePaysTheBulkRateInTheLastBlocks(t *testing.T) {
	ctx := context.Background()
	const estimate = 20_000
	edge := int64(testLockHeight - testDepth - 10) // the first tip of the last blocks: BulkBlocks is 10
	for _, c := range []struct {
		name  string
		tip   int64
		asked int64
		want  int64
	}{
		{"the block before the last blocks", edge - 1, 0, estimate},
		{"the first of the last blocks", edge, 0, BulkFeeRate},
		{"the depth below the lock height", testLockHeight - testDepth, 0, BulkFeeRate},
		{"past the lock height", testLockHeight + 1, 0, BulkFeeRate},
		{"a rate given in the last blocks", edge, 30_000, 30_000},
	} {
		b := newBench(t)
		b.node.out.Value, b.funded.Value, b.terms.Amount = 50*types.ShorsPerSOQ, 50*types.ShorsPerSOQ, 50*types.ShorsPerSOQ
		claim := b.claim(t)
		paid := 50*types.ShorsPerSOQ - claim.Outputs[0].Value
		b.waiting(claim, paid)
		b.node.estimate = rpc.FeeEstimate{NodeRate: estimate, Rate: estimate, Blocks: 2}
		b.node.info.Blocks, b.node.info.Headers = c.tip, c.tip
		child, err := Raise(ctx, b.node, b.party(b.payee), b.terms, claim, Raising{FeeRate: c.asked}, b.keep)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		fee := claim.Outputs[0].Value - child.Outputs[0].Value
		if want := c.want*(largestForm(claim).VSize()+tx.FeeMarginVBytes+child.VSize()+tx.FeeMarginVBytes) - paid; fee != want {
			t.Errorf("%s (tip %d): the child pays %d, want %d at %d shors a vB", c.name, c.tip, fee, want, c.want)
		}
	}

	b := newBench(t)
	b.node.info.Blocks, b.node.info.Headers = testLockHeight+1, testLockHeight+1
	refund := b.refund(t)
	paid := testFundedValue - refund.Outputs[0].Value
	b.waiting(refund, paid)
	b.node.estimate = rpc.FeeEstimate{NodeRate: estimate, Rate: estimate, Blocks: 2}
	replaced, err := Raise(ctx, b.node, b.party(b.payer), b.terms, refund, Raising{}, b.keep)
	if err != nil {
		t.Fatal(err)
	}
	if fee, want := testFundedValue-replaced.Outputs[0].Value, largestForm(replaced).EstimateFee(estimate); fee != want {
		t.Errorf("a refund past the lock height raised at no rate pays %d, want %d at the estimate", fee, want)
	}
}
