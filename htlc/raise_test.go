// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package htlc

import (
	"bytes"
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/keys"
	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// waiting puts a spend in the bench node's mempool alone, paying paid.
func (b *bench) waiting(spend *tx.Transaction, paid int64) {
	if b.node.entries == nil {
		b.node.entries = map[string]*rpc.MempoolEntry{}
	}
	size := spend.VSize()
	b.node.entries[spend.TxID()] = &rpc.MempoolEntry{Size: size, Fee: paid, ModifiedFee: paid,
		DescendantCount: 1, DescendantSize: size, DescendantFees: paid}
}

// spends reports whether t spends output vout of the transaction id.
func spends(t *tx.Transaction, i int, id string, vout uint32) bool {
	return displayID(t.Inputs[i].TxID) == id && t.Inputs[i].Vout == vout
}

// A claim at a rate a full lane holds out is raised by a child that spends
// its output to the same destination. The two together pay the rate for the
// child's size and the claim's largest relayed size, so a producer that
// selects by package takes them at the rate. The claim is not signed again.
func TestAWaitingClaimIsRaisedByAChildThatPaysForBoth(t *testing.T) {
	ctx := context.Background()
	const rate = 20_000
	b := newBench(t)
	claim := b.claim(t)
	paid := testFundedValue - claim.Outputs[0].Value
	b.waiting(claim, paid)
	b.node.estimate = rpc.FeeEstimate{NodeRate: rate, Rate: rate, Blocks: 2}

	child, err := Raise(ctx, b.node, b.party(b.payee), b.terms, claim, Raising{}, b.keep)
	if err != nil {
		t.Fatal(err)
	}
	if len(child.Inputs) != 1 || !spends(child, 0, claim.TxID(), 0) || child.Inputs[0].Sequence != 0xfffffffd {
		t.Fatalf("the child does not spend the claim's output alone with a sequence that signals replacement: %+v", child.Inputs)
	}
	if len(child.Outputs) != 1 || !bytes.Equal(child.Outputs[0].ScriptPubKey, claim.Outputs[0].ScriptPubKey) {
		t.Fatalf("the child does not pay the claim's destination alone")
	}
	if err := child.VerifyAll(); err != nil {
		t.Fatalf("the child does not verify: %v", err)
	}
	fee := claim.Outputs[0].Value - child.Outputs[0].Value
	want := int64(rate)*(largestForm(claim).VSize()+tx.FeeMarginVBytes+child.VSize()+tx.FeeMarginVBytes) - paid
	if fee != want {
		t.Errorf("the child pays %d, want %d: the rate for both less what the claim pays", fee, want)
	}
	if len(b.record) != 1 || len(b.node.ids) != 1 || b.node.ids[0] != child.TxID() || !strings.HasPrefix(b.record[0], child.TxID()) {
		t.Errorf("records %d, sent %v: want the child recorded, then sent", len(b.record), b.node.ids)
	}
	if b.signer.signs != 1 {
		t.Errorf("%d signatures, want the child's one: the claim is not signed again", b.signer.signs)
	}
}

// A claim of the smallest amount leaves 0.01 SOQ, too little to pay a child
// above the floor. The child then takes another output of the payee's own,
// and only as many as it needs.
func TestAChildOfTheSmallestClaimTakesAnotherInputOfThePayee(t *testing.T) {
	ctx := context.Background()
	b := newBench(t)
	b.terms.Amount = MinAmount
	b.node.out.Value = MinAmount
	b.funded.Value = MinAmount
	claim := b.claim(t)
	b.waiting(claim, MinAmount-claim.Outputs[0].Value)
	b.node.estimate = rpc.FeeEstimate{NodeRate: 20_000, Rate: 20_000, Blocks: 2}

	if _, err := Raise(ctx, b.node, b.party(b.payee), b.terms, claim, Raising{}, b.keep); !errors.Is(err, tx.ErrInsufficientFunds) {
		t.Fatalf("a child of the smallest claim with no other input: got %v, want tx.ErrInsufficientFunds", err)
	}
	b.quiet(t, "a child that cannot pay")

	other := func(n byte) types.UTXO {
		return types.UTXO{TxID: strings.Repeat(string("0123456789abcdef"[n]), 64), Vout: 2, Value: types.ShorsPerSOQ, Address: b.payee.addr}
	}
	child, err := Raise(ctx, b.node, b.party(b.payee), b.terms, claim, Raising{Inputs: []types.UTXO{other(1), other(2)}}, b.keep)
	if err != nil {
		t.Fatal(err)
	}
	if len(child.Inputs) != 2 || !spends(child, 0, claim.TxID(), 0) || !spends(child, 1, other(1).TxID, 2) {
		t.Fatalf("the child has %d inputs, want the claim's output and the first other output alone", len(child.Inputs))
	}
	if err := child.VerifyAll(); err != nil {
		t.Fatalf("the child does not verify: %v", err)
	}

	stranger := other(3)
	stranger.Address = b.elsewhere.addr
	if _, err := Raise(ctx, b.node, b.party(b.payee), b.terms, claim, Raising{Inputs: []types.UTXO{stranger}}, b.keep); !errors.Is(err, ErrNetwork) {
		t.Errorf("an input of another network: got %v, want ErrNetwork", err)
	}
}

// A raise at no rate pays at most the contract amount for the spend and any
// child together. The figures of the review: a claim of MinAmount at the
// estimate, 1,000, the tip 40 blocks before the lock height at a depth of 30,
// so the raise takes BulkFeeRate, and one other output of 60 SOQ named. The
// bulk rate alone asks about 36.8 SOQ of the child; the package pays the
// contract amount. A rate the caller gives keeps the 100 SOQ child limit
// alone. A cap below what the node takes over the child it would replace is
// refused with ErrRaiseCap, before the signer is asked.
func TestARaiseAtNoRatePaysAtMostTheContractAmount(t *testing.T) {
	ctx := context.Background()
	setup := func() (*bench, *tx.Transaction, int64, types.UTXO) {
		b := newBench(t)
		b.terms.Amount, b.node.out.Value, b.funded.Value = MinAmount, MinAmount, MinAmount
		claim := b.claim(t)
		paid := MinAmount - claim.Outputs[0].Value
		b.waiting(claim, paid)
		b.node.estimate = rpc.FeeEstimate{NodeRate: types.RecommendedFeeRate, Rate: types.RecommendedFeeRate, Blocks: 2}
		tip := int64(testLockHeight - 40)
		b.node.info.Blocks, b.node.info.Headers = tip, tip
		aux := types.UTXO{TxID: strings.Repeat("1", 64), Vout: 2, Value: 60 * types.ShorsPerSOQ, Address: b.payee.addr}
		return b, claim, paid, aux
	}

	b, claim, paid, aux := setup()
	child, err := Raise(ctx, b.node, b.party(b.payee), b.terms, claim, Raising{Inputs: []types.UTXO{aux}}, b.keep)
	if err != nil {
		t.Fatal(err)
	}
	in := claim.Outputs[0].Value
	if len(child.Inputs) == 2 {
		in += aux.Value
	}
	if fee := in - child.Outputs[0].Value; paid+fee != MinAmount {
		t.Errorf("the claim pays %d and its child %d at no rate in the last blocks: %d together, want the contract amount %d", paid, fee, paid+fee, int64(MinAmount))
	}

	b, claim, _, aux = setup()
	child, err = Raise(ctx, b.node, b.party(b.payee), b.terms, claim, Raising{FeeRate: BulkFeeRate, Bulk: true, Inputs: []types.UTXO{aux}}, b.keep)
	if err != nil {
		t.Fatal(err)
	}
	if fee := claim.Outputs[0].Value + aux.Value - child.Outputs[0].Value; fee <= MinAmount {
		t.Errorf("a child at BulkFeeRate given by the caller pays %d, want the rate's fee, above the contract amount", fee)
	}

	// Terms that name more than the output holds: the cap is the output's
	// value.
	b, claim, paid, aux = setup()
	b.terms.Amount = 2 * MinAmount
	child, err = Raise(ctx, b.node, b.party(b.payee), b.terms, claim, Raising{Inputs: []types.UTXO{aux}}, b.keep)
	if err != nil {
		t.Fatal(err)
	}
	in = claim.Outputs[0].Value
	if len(child.Inputs) == 2 {
		in += aux.Value
	}
	if fee := in - child.Outputs[0].Value; paid+fee != MinAmount {
		t.Errorf("terms of twice the output: the claim and its child pay %d, want the output's value %d", paid+fee, int64(MinAmount))
	}

	// A child already in the mempool pays all but 1,000 shors of the cap: its
	// replacement must pay its fee and 10 shors a vB more.
	b, claim, _, aux = setup()
	e := b.node.entries[claim.TxID()]
	e.DescendantCount, e.DescendantSize, e.DescendantFees = 2, e.Size+1_000, MinAmount-1_000
	if _, err := Raise(ctx, b.node, b.party(b.payee), b.terms, claim, Raising{Inputs: []types.UTXO{aux}}, b.keep); !errors.Is(err, ErrRaiseCap) {
		t.Errorf("a raise at no rate whose cap is below the replacement's fee: got %v, want ErrRaiseCap", err)
	}
	b.quiet(t, "a raise past the cap")

	// A claim of an output funded above the amount, already paying all but
	// 1,104 shors of it: a child below the relay floor of 100 shors a vB for
	// its own size is refused, not signed.
	b, _, _, aux = setup()
	b.node.out.Value, b.funded.Value = 2*MinAmount, 2*MinAmount
	claim, err = BuildClaim(b.p, b.funded, b.preimage, b.payee.addr, 2_596, b.m, b.payee.addr)
	if err != nil {
		t.Fatal(err)
	}
	if paid = 2*MinAmount - claim.Outputs[0].Value; paid != 4_350_896 {
		t.Fatalf("the claim pays %d, want 4,350,896", paid)
	}
	b.waiting(claim, paid)
	if _, err := Raise(ctx, b.node, b.party(b.payee), b.terms, claim, Raising{Inputs: []types.UTXO{aux}}, b.keep); !errors.Is(err, ErrRaiseCap) {
		t.Errorf("a raise at no rate whose cap leaves the child below the relay floor: got %v, want ErrRaiseCap", err)
	}
	b.quiet(t, "a child below the relay floor")

	// A refund of an output funded above the amount: at no rate its
	// replacement pays at most the amount, and refuses when the node asks more.
	for _, c := range []struct {
		name     string
		estimate int64
		want     error
	}{
		{"an estimate past the cap", 10_000, nil},
		{"a waiting refund at the cap", 0, ErrRaiseCap},
	} {
		b := newBench(t)
		b.terms.Amount = MinAmount
		b.node.info.Blocks, b.node.info.Headers = testLockHeight, testLockHeight
		refund := b.refund(t)
		paid := testFundedValue - refund.Outputs[0].Value
		b.waiting(refund, paid)
		b.node.estimate = rpc.FeeEstimate{NodeRate: c.estimate, Rate: c.estimate, Blocks: 2}
		if c.want != nil {
			e := b.node.entries[refund.TxID()]
			e.Fee, e.ModifiedFee, e.DescendantFees = MinAmount, MinAmount, MinAmount
			b.node.estimate = rpc.FeeEstimate{NodeRate: 10_000, Rate: 10_000, Blocks: 2}
		}
		got, err := Raise(ctx, b.node, b.party(b.payer), b.terms, refund, Raising{}, b.keep)
		if !errors.Is(err, c.want) {
			t.Fatalf("%s: got %v, want %v", c.name, err, c.want)
		}
		if c.want != nil {
			b.quiet(t, c.name)
			continue
		}
		if fee := testFundedValue - got.Outputs[0].Value; fee > MinAmount || fee <= MinAmount-largestForm(got).VSize()-tx.FeeMarginVBytes {
			t.Errorf("%s: the replacement pays %d, want the most within the contract amount %d", c.name, fee, int64(MinAmount))
		}
	}
}

// The second raise of the review: a claim of MinAmount whose child took one
// more output at 800,000 shors a vB with Bulk, raised to BulkFeeRate with the
// same outputs named. A child of the claim's output alone owes the first
// child's fee and the relay increment, above the ceiling for its size; one
// with the other output again is within it. Raise tries the further input
// before it refuses at the ceiling.
func TestARaiseTriesMoreInputsBeforeTheCeiling(t *testing.T) {
	ctx := context.Background()
	b := newBench(t)
	b.terms.Amount, b.node.out.Value, b.funded.Value = MinAmount, MinAmount, MinAmount
	claim := b.claim(t)
	paid := MinAmount - claim.Outputs[0].Value
	b.waiting(claim, paid)
	other := func(n byte) types.UTXO {
		return types.UTXO{TxID: strings.Repeat(string("0123456789abcdef"[n]), 64), Vout: 2, Value: 60 * types.ShorsPerSOQ, Address: b.payee.addr}
	}
	ins := []types.UTXO{other(1), other(2)}
	first, err := Raise(ctx, b.node, b.party(b.payee), b.terms, claim, Raising{FeeRate: 800_000, Bulk: true, Inputs: ins}, b.keep)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Inputs) != 2 {
		t.Fatalf("the first child has %d inputs, want the claim's output and one other", len(first.Inputs))
	}
	firstFee := claim.Outputs[0].Value + ins[0].Value - first.Outputs[0].Value
	e := b.node.entries[claim.TxID()]
	e.DescendantCount, e.DescendantSize, e.DescendantFees = 2, e.Size+first.VSize(), paid+firstFee

	if _, err := Raise(ctx, b.node, b.party(b.payee), b.terms, claim, Raising{FeeRate: BulkFeeRate, Bulk: true}, b.keep); !errors.Is(err, tx.ErrFeeTooHigh) {
		t.Errorf("a second raise to BulkFeeRate with no other output named: got %v, want tx.ErrFeeTooHigh at the ceiling", err)
	}
	second, err := Raise(ctx, b.node, b.party(b.payee), b.terms, claim, Raising{FeeRate: BulkFeeRate, Bulk: true, Inputs: ins}, b.keep)
	if err != nil {
		t.Fatalf("a second raise to BulkFeeRate with the same outputs: %v", err)
	}
	if len(second.Inputs) != 2 || !spends(second, 1, ins[0].TxID, 2) {
		t.Fatalf("the second child has %d inputs, want the claim's output and the first other", len(second.Inputs))
	}
	fee := claim.Outputs[0].Value + ins[0].Value - second.Outputs[0].Value
	if size := largestForm(claim).VSize() + tx.FeeMarginVBytes + second.VSize() + tx.FeeMarginVBytes; paid+fee > BulkFeeRate*size {
		t.Errorf("the claim and the second child pay %d for %d virtual bytes, above BulkFeeRate", paid+fee, size)
	}
	if fee < firstFee+incrementalRelayRate*(second.VSize()+tx.FeeMarginVBytes) {
		t.Errorf("the second child pays %d, less than the first's %d and the relay increment", fee, firstFee)
	}
}

// A refund of MinAmount waiting at the recommended rate is replaced from
// 1,010 shors a vB, the fees it replaces and the relay increment, up to 2,010,
// the most that keeps its output at tx.SoftDustLimit: (4,352,000 - 1,000,000)
// / 1,667, rounded down. The figures SECURITY states.
func TestARefundOfMinAmountIsRaisedFrom1010To2010(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		asked, pays int64
		want        error
	}{
		{1_001, 1_010, nil},
		{2_010, 2_010, nil},
		{2_011, 0, tx.ErrBelowDust},
	} {
		b := newBench(t)
		b.terms.Amount, b.node.out.Value, b.funded.Value = MinAmount, MinAmount, MinAmount
		b.node.info.Blocks, b.node.info.Headers = testLockHeight, testLockHeight
		refund := b.refund(t)
		paid := MinAmount - refund.Outputs[0].Value
		if paid != 1_667_000 {
			t.Fatalf("a refund of MinAmount at the recommended rate pays %d, want 1,667,000", paid)
		}
		b.waiting(refund, paid)
		got, err := Raise(ctx, b.node, b.party(b.payer), b.terms, refund, Raising{FeeRate: c.asked}, b.keep)
		if !errors.Is(err, c.want) {
			t.Fatalf("a raise at %d: got %v, want %v", c.asked, err, c.want)
		}
		if c.want == nil && MinAmount-got.Outputs[0].Value != c.pays*1_667 {
			t.Errorf("a raise at %d pays %d, want %d shors a vB for 1,667", c.asked, MinAmount-got.Outputs[0].Value, c.pays)
		}
	}
}

// A prioritisetransaction delta below zero on a waiting child can make the
// fee a replacement owes negative while the claim alone pays the rate asked.
// Raise signs no child of a fee below one shor: the claim already pays it.
func TestARaiseSignsNoChildOfANegativeFee(t *testing.T) {
	ctx := context.Background()
	b := newBench(t)
	claim, err := BuildClaim(b.p, b.funded, b.preimage, b.payee.addr, 3*testFeeRate, b.m, b.payee.addr)
	if err != nil {
		t.Fatal(err)
	}
	paid := testFundedValue - claim.Outputs[0].Value
	b.waiting(claim, paid)
	e := b.node.entries[claim.TxID()]
	e.DescendantCount, e.DescendantSize, e.DescendantFees = 2, e.Size+1_000, paid-5*types.ShorsPerSOQ
	if _, err := Raise(ctx, b.node, b.party(b.payee), b.terms, claim, Raising{FeeRate: testFeeRate}, b.keep); !errors.Is(err, ErrRaised) {
		t.Errorf("a raise over a child lowered by a delta below zero: got %v, want ErrRaised", err)
	}
	b.quiet(t, "a child of a negative fee")
}

// A child the mempool holds is replaced by the next raise: the new child pays
// the fees it replaces and the relay increment for its own size, at a higher
// rate. Asked at the rate the two already pay, Raise sends nothing.
func TestASecondRaiseReplacesTheChild(t *testing.T) {
	ctx := context.Background()
	b := newBench(t)
	claim := b.claim(t)
	paid := testFundedValue - claim.Outputs[0].Value
	b.node.estimate = rpc.FeeEstimate{NodeRate: 2_000, Rate: 2_000, Blocks: 2}
	b.waiting(claim, paid)
	first, err := Raise(ctx, b.node, b.party(b.payee), b.terms, claim, Raising{}, b.keep)
	if err != nil {
		t.Fatal(err)
	}
	firstFee := claim.Outputs[0].Value - first.Outputs[0].Value
	e := b.node.entries[claim.TxID()]
	e.DescendantCount, e.DescendantSize, e.DescendantFees = 2, e.Size+first.VSize(), paid+firstFee

	if _, err := Raise(ctx, b.node, b.party(b.payee), b.terms, claim, Raising{}, b.keep); !errors.Is(err, ErrRaised) {
		t.Errorf("a second raise at the same rate: got %v, want ErrRaised", err)
	}
	// The first child's two margin bytes already pay 2,001. At 2,003 the rate
	// alone would add less than the relay increment, so the increment sets the
	// fee: the fees replaced and 10 shors a vB for the new child's size.
	if _, err := Raise(ctx, b.node, b.party(b.payee), b.terms, claim, Raising{FeeRate: 2_003}, b.keep); err != nil {
		t.Fatalf("a second raise three shors a vB higher: %v", err)
	}
	second := b.node.sent[len(b.node.sent)-1]
	var got *tx.Transaction
	for _, r := range b.record {
		if strings.HasSuffix(r, second) {
			got = parseRecorded(t, r)
		}
	}
	secondFee := claim.Outputs[0].Value - got.Outputs[0].Value
	if secondFee < firstFee+incrementalRelayRate*(got.VSize()+tx.FeeMarginVBytes) {
		t.Errorf("the second child pays %d, want at least the first's %d and %d for its size", secondFee, firstFee, incrementalRelayRate*(got.VSize()+1))
	}
	if secondFee*first.VSize() <= firstFee*got.VSize() {
		t.Errorf("the second child's rate is not above the first's: %d for %d against %d for %d", secondFee, got.VSize(), firstFee, first.VSize())
	}

	// A child of 100 virtual bytes at 30,000 shors a vB, replaced by a larger
	// one: its fee is set by the rate of the child it replaces, above both the
	// rate asked and the relay increment.
	const heldSize, heldRate = 100, 30_000
	e.DescendantCount, e.DescendantSize, e.DescendantFees = 2, e.Size+heldSize, paid+heldSize*heldRate
	third, err := Raise(ctx, b.node, b.party(b.payee), b.terms, claim, Raising{FeeRate: 5_003}, b.keep)
	if err != nil {
		t.Fatalf("a raise over a small child at a high rate: %v", err)
	}
	thirdFee := claim.Outputs[0].Value - third.Outputs[0].Value
	if thirdFee*heldSize <= heldSize*heldRate*(third.VSize()+tx.FeeMarginVBytes) {
		t.Errorf("the replacing child pays %d for %d virtual bytes, not above the replaced child's %d shors a vB", thirdFee, third.VSize()+tx.FeeMarginVBytes, heldRate)
	}
}

// A waiting refund of the party's own is replaced by a new refund to the same
// destination at the rate, and at least at the rate that pays the fee it
// replaces and the relay increment.
func TestAWaitingRefundIsReplacedAtAHigherRate(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name       string
		asked      int64
		wantRate   int64
		wantRaised bool
	}{
		{"the estimate of a full lane", 5_000, 5_000, false},
		{"a rate below the relay increment above the refund's", 1_005, 1_010, false},
		{"the rate the refund pays", testFeeRate, 0, true},
	} {
		b := newBench(t)
		b.node.info.Blocks, b.node.info.Headers = testLockHeight, testLockHeight
		refund := b.refund(t)
		paid := testFundedValue - refund.Outputs[0].Value
		b.waiting(refund, paid)
		b.node.estimate = rpc.FeeEstimate{NodeRate: c.asked, Rate: c.asked, Blocks: 2}
		replaced, err := Raise(ctx, b.node, b.party(b.payer), b.terms, refund, Raising{}, b.keep)
		if c.wantRaised {
			if !errors.Is(err, ErrRaised) {
				t.Errorf("%s: got %v, want ErrRaised", c.name, err)
			}
			b.quiet(t, c.name)
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if err := VerifySpend(replaced, b.p, testFundedValue); err != nil {
			t.Fatalf("%s: the replacement is not a refund of the contract: %v", c.name, err)
		}
		if !spends(replaced, 0, b.funded.TxID, b.funded.Vout) || !bytes.Equal(replaced.Outputs[0].ScriptPubKey, refund.Outputs[0].ScriptPubKey) {
			t.Errorf("%s: the replacement does not spend the same output to the same destination", c.name)
		}
		if fee, want := testFundedValue-replaced.Outputs[0].Value, largestForm(replaced).EstimateFee(c.wantRate); fee != want {
			t.Errorf("%s: the replacement pays %d, want %d at %d shors a vB", c.name, fee, want, c.wantRate)
		}
	}
}

// Raise refuses before the signer is asked, and sends nothing, when the spend
// is not one it may raise.
func TestRaiseRefusesBeforeTheSignerIsAsked(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name  string
		setup func(b *bench) (Party, *tx.Transaction, Raising)
		want  error
	}{
		{"a claim the mempool does not hold", func(b *bench) (Party, *tx.Transaction, Raising) {
			return b.party(b.payee), b.claim(t), Raising{FeeRate: 5_000}
		}, ErrNotWaiting},
		{"a contract output a block spends", func(b *bench) (Party, *tx.Transaction, Raising) {
			c := b.claim(t)
			b.waiting(c, 1)
			b.node.out = nil
			return b.party(b.payee), c, Raising{FeeRate: 5_000}
		}, ErrSpent},
		{"the payer raising the claim", func(b *bench) (Party, *tx.Transaction, Raising) {
			c := b.claim(t)
			b.waiting(c, 1)
			return b.party(b.payer), c, Raising{FeeRate: 5_000}
		}, ErrWrongKey},
		{"the payee raising the refund", func(b *bench) (Party, *tx.Transaction, Raising) {
			r := b.refund(t)
			b.waiting(r, 1)
			return b.party(b.payee), r, Raising{FeeRate: 5_000}
		}, ErrWrongKey},
		{"a claim with another secret", func(b *bench) (Party, *tx.Transaction, Raising) {
			c := clone(b.claim(t))
			c.Inputs[0].WitnessData[2][0] ^= 1
			b.waiting(c, 1)
			return b.party(b.payee), c, Raising{FeeRate: 5_000}
		}, ErrPreimage},
		{"a claim of another output", func(b *bench) (Party, *tx.Transaction, Raising) {
			c := b.claim(t)
			b.waiting(c, 1)
			b.node.out.ScriptPubKey.Hex = "5120" + strings.Repeat("00", 32)
			return b.party(b.payee), c, Raising{FeeRate: 5_000}
		}, ErrFundedOutput},
		{"a spend with two outputs", func(b *bench) (Party, *tx.Transaction, Raising) {
			c := clone(b.claim(t))
			c.AddOutput(1, c.Outputs[0].ScriptPubKey)
			b.waiting(c, 1)
			return b.party(b.payee), c, Raising{FeeRate: 5_000}
		}, ErrSpendForm},
		{"a claim already at the rate", func(b *bench) (Party, *tx.Transaction, Raising) {
			c := b.claim(t)
			b.waiting(c, testFundedValue-c.Outputs[0].Value)
			return b.party(b.payee), c, Raising{FeeRate: testFeeRate}
		}, ErrRaised},
		{"a rate above the limits of package tx", func(b *bench) (Party, *tx.Transaction, Raising) {
			c := b.claim(t)
			b.waiting(c, 1)
			return b.party(b.payee), c, Raising{FeeRate: tx.MaxFeeRateShorsPerVB + 1}
		}, tx.ErrFeeTooHigh},
		{"a child fee above tx.MaxFeeShors at the highest rate without Bulk", func(b *bench) (Party, *tx.Transaction, Raising) {
			c := b.claim(t)
			b.waiting(c, 1)
			return b.party(b.payee), c, Raising{FeeRate: tx.MaxFeeRateShorsPerVB}
		}, tx.ErrFeeTooHigh},
		{"a rate above BulkFeeRate with Bulk", func(b *bench) (Party, *tx.Transaction, Raising) {
			c := b.claim(t)
			b.waiting(c, 1)
			return b.party(b.payee), c, Raising{FeeRate: BulkFeeRate + 1, Bulk: true}
		}, tx.ErrFeeTooHigh},
		{"a refund above the limits of package tx", func(b *bench) (Party, *tx.Transaction, Raising) {
			b.node.info.Blocks, b.node.info.Headers = testLockHeight, testLockHeight
			r := b.refund(t)
			b.waiting(r, 1)
			return b.party(b.payer), r, Raising{FeeRate: tx.MaxFeeRateShorsPerVB + 1}
		}, tx.ErrFeeTooHigh},
		{"a claim to a destination the signer cannot spend", func(b *bench) (Party, *tx.Transaction, Raising) {
			kp, err := keys.GenerateKeyForNetwork("sq")
			if err != nil {
				t.Fatal(err)
			}
			c, err := BuildClaim(b.p, b.funded, b.preimage, kp.Address, testFeeRate, b.m, b.payee.addr)
			if err != nil {
				t.Fatal(err)
			}
			b.waiting(c, 1)
			return b.party(b.payee), c, Raising{FeeRate: 5_000}
		}, ErrDestination},
		{"a claim to another key, the signer giving its own key for any address", func(b *bench) (Party, *tx.Transaction, Raising) {
			kp, err := keys.GenerateKeyForNetwork("sq")
			if err != nil {
				t.Fatal(err)
			}
			c, err := BuildClaim(b.p, b.funded, b.preimage, kp.Address, testFeeRate, b.m, b.payee.addr)
			if err != nil {
				t.Fatal(err)
			}
			b.waiting(c, 1)
			party := b.party(b.payee)
			party.Signer = oneKey{b.signer, b.payee.addr}
			return party, c, Raising{FeeRate: 5_000}
		}, ErrDestination},
		{"a negative rate", func(b *bench) (Party, *tx.Transaction, Raising) {
			c := b.claim(t)
			b.waiting(c, 1)
			return b.party(b.payee), c, Raising{FeeRate: -1}
		}, tx.ErrInvalidAmount},
		{"a rate that overflows the fee of a claim", func(b *bench) (Party, *tx.Transaction, Raising) {
			c := b.claim(t)
			b.waiting(c, 1)
			return b.party(b.payee), c, Raising{FeeRate: math.MaxInt64 / 1_000, Bulk: true}
		}, tx.ErrFeeTooHigh},
		{"a rate that overflows the fee of a refund", func(b *bench) (Party, *tx.Transaction, Raising) {
			b.node.info.Blocks, b.node.info.Headers = testLockHeight, testLockHeight
			r := b.refund(t)
			b.waiting(r, 1)
			return b.party(b.payer), r, Raising{FeeRate: math.MaxInt64 / 1_000}
		}, tx.ErrFeeTooHigh},
		{"a replacement whose floor passes the ceiling without Bulk", func(b *bench) (Party, *tx.Transaction, Raising) {
			b.node.info.Blocks, b.node.info.Headers = testLockHeight, testLockHeight
			r := b.refund(t)
			// One shor below the highest rate for the refund's size: the floor of
			// the replacement is 10 shors a vB above the ceiling.
			b.waiting(r, tx.MaxFeeRateShorsPerVB*(largestForm(r).VSize()+tx.FeeMarginVBytes)-1)
			return b.party(b.payer), r, Raising{FeeRate: tx.MaxFeeRateShorsPerVB}
		}, tx.ErrFeeTooHigh},
		{"a child below the claim's child", func(b *bench) (Party, *tx.Transaction, Raising) {
			c := b.claim(t)
			b.waiting(c, 1)
			e := b.node.entries[c.TxID()]
			e.DescendantCount, e.DescendantSize, e.DescendantFees = 3, e.Size+2_000, 1+2_000*5_000
			return b.party(b.payee), c, Raising{FeeRate: 20_000}
		}, ErrDescendants},
		{"a replacing child whose fee passes the node's 100 SOQ", func(b *bench) (Party, *tx.Transaction, Raising) {
			b.node.out.Value, b.funded.Value, b.terms.Amount = 50*types.ShorsPerSOQ, 50*types.ShorsPerSOQ, 50*types.ShorsPerSOQ
			c := b.claim(t)
			paid := 50*types.ShorsPerSOQ - c.Outputs[0].Value
			b.waiting(c, paid)
			// The claim held at 20,000 vB keeps the package within the bulk
			// ceiling; the replacement floor puts the child just past 100 SOQ.
			e := b.node.entries[c.TxID()]
			e.Size = 20_000
			e.DescendantCount, e.DescendantSize, e.DescendantFees = 2, e.Size+20_000, paid+100*types.ShorsPerSOQ
			return b.party(b.payee), c, Raising{FeeRate: 300_000, Bulk: true}
		}, tx.ErrFeeTooHigh},
		{"an input of the payee's worth more than tx.MaxMoney with the claim", func(b *bench) (Party, *tx.Transaction, Raising) {
			b.terms.Amount, b.node.out.Value, b.funded.Value = MinAmount, MinAmount, MinAmount
			c := b.claim(t)
			b.waiting(c, MinAmount-c.Outputs[0].Value)
			big := types.UTXO{TxID: strings.Repeat("5", 64), Vout: 0, Value: tx.MaxMoney, Address: b.payee.addr}
			return b.party(b.payee), c, Raising{FeeRate: 20_000, Inputs: []types.UTXO{big}}
		}, tx.ErrInvalidAmount},
		{"an input of the payee's worth nothing", func(b *bench) (Party, *tx.Transaction, Raising) {
			b.terms.Amount, b.node.out.Value, b.funded.Value = MinAmount, MinAmount, MinAmount
			c := b.claim(t)
			b.waiting(c, MinAmount-c.Outputs[0].Value)
			none := types.UTXO{TxID: strings.Repeat("6", 64), Vout: 0, Value: 0, Address: b.payee.addr}
			return b.party(b.payee), c, Raising{FeeRate: 20_000, Inputs: []types.UTXO{none}}
		}, tx.ErrInvalidAmount},
		{"terms with lines out of order", func(b *bench) (Party, *tx.Transaction, Raising) {
			c := b.claim(t)
			b.waiting(c, 1)
			b.terms.Line30 = b.terms.Line120 + 1
			return b.party(b.payee), c, Raising{FeeRate: 5_000}
		}, ErrDepth},
	} {
		b := newBench(t)
		party, spend, r := c.setup(b)
		b.signer.signs = 0
		got, err := Raise(ctx, b.node, party, b.terms, spend, r, b.keep)
		if !errors.Is(err, c.want) || got != nil {
			t.Errorf("%s: got %v (transaction returned: %v), want %v", c.name, err, got != nil, c.want)
		}
		b.quiet(t, c.name)
	}

	// A claim raised to the bulk rate on a contract worth enough pays it.
	b := newBench(t)
	b.node.out.Value, b.funded.Value, b.terms.Amount = 50*types.ShorsPerSOQ, 50*types.ShorsPerSOQ, 50*types.ShorsPerSOQ
	c := b.claim(t)
	b.waiting(c, 50*types.ShorsPerSOQ-c.Outputs[0].Value)
	if _, err := Raise(ctx, b.node, b.party(b.payee), b.terms, c, Raising{FeeRate: BulkFeeRate, Bulk: true}, b.keep); err != nil {
		t.Errorf("a claim of 50 SOQ raised at BulkFeeRate with Bulk: %v", err)
	}
}

// A claim pays a key the payee's signer holds: only that key can sign the
// child that raises it.
func TestClaimRefusesADestinationItsSignerCannotSpend(t *testing.T) {
	b := newBench(t)
	kp, err := keys.GenerateKeyForNetwork("sq")
	if err != nil {
		t.Fatal(err)
	}
	_, err = Claim(context.Background(), b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, b.preimage,
		Spend{PayToAddress: kp.Address, FeeRate: testFeeRate}, 1, b.keep)
	if !errors.Is(err, ErrDestination) {
		t.Errorf("a claim to an address the signer holds no key for: got %v, want ErrDestination", err)
	}
	b.quiet(t, "a claim no child could raise")

	// A signer that gives its own key whatever address it is asked for: the
	// key's hash must be the destination's program.
	b = newBench(t)
	party := b.party(b.payee)
	party.Signer = oneKey{b.signer, b.payee.addr}
	s := Spend{PayToAddress: kp.Address, FeeRate: testFeeRate}
	if _, err := Claim(context.Background(), b.node, party, b.terms, b.funded.TxID, b.funded.Vout, b.preimage, s, 1, b.keep); !errors.Is(err, ErrDestination) {
		t.Errorf("a claim to another key, the signer giving its own for any address: got %v, want ErrDestination", err)
	}
	if _, err := ClaimPublicSecret(context.Background(), b.node, party, b.terms, b.funded.TxID, b.funded.Vout, b.preimage, s, b.keep); !errors.Is(err, ErrDestination) {
		t.Errorf("a public-secret claim to another key, the signer giving its own for any address: got %v, want ErrDestination", err)
	}
	b.quiet(t, "a claim to a key the signer does not hold")
}

// oneKey is a signer that gives the key of addr for any address it is asked.
type oneKey struct {
	inner tx.Signer
	addr  string
}

func (o oneKey) Sign(a string, d []byte) ([]byte, error) { return o.inner.Sign(a, d) }
func (o oneKey) PublicKeyFor(string) ([]byte, error)     { return o.inner.PublicKeyFor(o.addr) }

// parseRecorded reads a record line of the bench, "txid rawhex", back into a
// transaction.
func parseRecorded(t *testing.T, line string) *tx.Transaction {
	t.Helper()
	_, rawHex, _ := strings.Cut(line, " ")
	got, err := tx.DeserializeHex(rawHex)
	if err != nil {
		t.Fatal(err)
	}
	return got
}
