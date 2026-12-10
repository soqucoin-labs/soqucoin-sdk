// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package htlc

import (
	"context"
	"errors"
	"math"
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

// nodeTakesReplacement is the node's rule for a spend of own virtual bytes
// that pays fee over a waiting one (soqucoin src/validation.cpp, the
// replacement checks): at least the fees it replaces and 10 shors a vB of its
// own size, and a higher rate than the waiting spend's, in shors per 1,000
// virtual bytes rounded down (CFeeRate).
func nodeTakesReplacement(fee, own int64, waiting rpc.MempoolEntry) bool {
	return fee >= waiting.DescendantFees+incrementalRelayRate*own &&
		fee*1000/own > waiting.ModifiedFee*1000/waiting.Size
}

// floorRule is replacementFloor's rule, stricter than the node's: the 10
// shors a vB on the size the spend is priced at, which is at least the size
// it is sent at, as the refund's replacement has always priced it.
func floorRule(fee, priced, own int64, waiting rpc.MempoolEntry) bool {
	return fee >= waiting.DescendantFees+incrementalRelayRate*priced && nodeTakesReplacement(fee, own, waiting)
}

// held returns what the node's mempool holds of a waiting spend: its bytes,
// and its entry at the size the node holds, honest or the largest relayed.
func held(spend *tx.Transaction, paid int64, largest bool) *rpc.MempoolSpend {
	size := spend.VSize()
	if largest {
		size = largestForm(spend).VSize()
	}
	return &rpc.MempoolSpend{TxID: spend.TxID(), Hex: spend.SerializeHex(), Entry: rpc.MempoolEntry{Size: size, Fee: paid, ModifiedFee: paid,
		DescendantCount: 1, DescendantSize: size, DescendantFees: paid}}
}

// Past the lock height the payer's refund may already wait in the mempool.
// It signals replacement, so the payee's claim replaces it: ClaimPublicSecret
// reads the output from the blocks alone, reads the waiting refund from the
// node, and pays what the node asks of a replacement, at no rate and at a
// rate below that. Claim reads the mempool too and refuses.
func TestAPayeeWithAPublicSecretSendsOverAWaitingRefund(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name    string
		rate    int64 // the refund's
		largest bool  // the node holds the refund in its largest relayed form
		asked   int64 // the claim's; zero takes the estimate
		held    int64 // the size and fee the node holds the refund at, when set
	}{
		{"a refund at the recommended rate, the claim at no rate", types.RecommendedFeeRate, false, 0, 0},
		{"the same, the refund held in its largest form", types.RecommendedFeeRate, true, 0, 0},
		{"a refund at 5,000, the claim asked at 1,000", 5_000, false, testFeeRate, 0},
		{"a refund at 50,000, the claim at no rate", 50_000, false, 0, 0},
		{"a refund of further inputs, 3,000 virtual bytes at 2,000, the claim at no rate", types.RecommendedFeeRate, false, 0, 3_000},
	} {
		b := newBench(t)
		b.node.info.Blocks, b.node.info.Headers = testLockHeight+1, testLockHeight+1
		b.node.mempoolSpends = true
		b.node.estimate = rpc.FeeEstimate{NodeRate: types.RecommendedFeeRate, Rate: types.RecommendedFeeRate, Blocks: 2}
		refund, err := BuildRefund(b.p, b.funded, b.payer.addr, c.rate, b.m, b.payer.addr)
		if err != nil {
			t.Fatal(err)
		}
		b.node.spender = held(refund, testFundedValue-refund.Outputs[0].Value, c.largest)
		if c.held > 0 {
			e := &b.node.spender.Entry
			e.Size, e.DescendantSize = c.held, c.held
			e.Fee, e.ModifiedFee, e.DescendantFees = 2_000*c.held, 2_000*c.held, 2_000*c.held
		}
		claim, err := ClaimPublicSecret(ctx, b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, b.preimage,
			Spend{PayToAddress: b.payee.addr, FeeRate: c.asked}, b.keep)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		fee := testFundedValue - claim.Outputs[0].Value
		if !nodeTakesReplacement(fee, claim.VSize(), b.node.spender.Entry) {
			t.Errorf("%s: the claim pays %d for %d virtual bytes, and the node keeps the refund of %d for %d", c.name, fee, claim.VSize(), b.node.spender.Entry.Fee, b.node.spender.Entry.Size)
		}
		if c.asked == 0 || c.rate > c.asked {
			if priced := largestForm(claim).VSize() + tx.FeeMarginVBytes; floorRule(fee-priced, priced, claim.VSize(), b.node.spender.Entry) {
				t.Errorf("%s: the claim pays %d, one shor a vB more than the floor would", c.name, fee)
			}
		}
		if len(b.node.sent) != 1 || b.node.sent[0] != claim.SerializeHex() {
			t.Errorf("%s: %d broadcasts, want the claim", c.name, len(b.node.sent))
		}
		if len(b.node.withMempool) != 2 || b.node.withMempool[0] || !b.node.withMempool[1] {
			t.Errorf("%s: the output was read with the mempool %v, want from the blocks alone, then with the mempool", c.name, b.node.withMempool)
		}
		if b.node.spenderLeast != leastSpendVSize {
			t.Errorf("%s: the waiting spend was read from %d virtual bytes, want %d", c.name, b.node.spenderLeast, leastSpendVSize)
		}
	}

	b := newBench(t)
	b.node.info.Blocks, b.node.info.Headers = testLockHeight-testDepth-DefaultInclusion, testLockHeight-testDepth-DefaultInclusion
	b.node.mempoolSpends = true
	s := Spend{PayToAddress: b.payee.addr, FeeRate: testFeeRate}
	if _, err := Claim(ctx, b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, b.preimage, s, DefaultInclusion, b.keep); !errors.Is(err, ErrNotFunded) {
		t.Errorf("Claim with a spend in the mempool: got %v, want ErrNotFunded", err)
	}
	b.quiet(t, "Claim with a spend in the mempool")
}

// reformed returns the spend with another sequence and lock time. Its
// signature no longer verifies: the bench's node holds what it is told to
// hold, and the regtest case signs such a refund for a real node.
func reformed(spend *tx.Transaction, sequence, lockTime uint32) *tx.Transaction {
	s := clone(spend)
	s.Inputs[0].Sequence = sequence
	s.LockTime = lockTime
	return s
}

// A payer can sign its refund with sequence 0xfffffffe, which does not signal
// replacement. From node 2.7.0 a mempool spend of a witness version 6 output
// that sets a lock time has no opt-out from replacement while the version 6
// rules run (soqucoin src/validation.cpp, the check for conflicts), and a
// refund sets its lock time to pass the script. ClaimPublicSecret replaces
// that refund as it replaces one that signals: at the lock height and past
// it, at no rate and at a rate below what the node asks. The node reads the
// sequence and the lock time and not the kind of the spend, so a claim in
// another form is replaced as well when it sets a lock time, or signals with
// none.
func TestAPublicSecretClaimReplacesARefundThatDoesNotSignal(t *testing.T) {
	ctx := context.Background()
	refund := func(b *bench) *tx.Transaction { return b.refund(t) }
	claim := func(b *bench) *tx.Transaction { return b.claim(t) }
	for _, c := range []struct {
		name     string
		tip      int64
		spend    func(b *bench) *tx.Transaction
		sequence uint32
		lockTime uint32
		asked    int64 // the claim's rate; zero takes the estimate
	}{
		{"a refund at the lock height, the claim at no rate", testLockHeight, refund, ClaimSequence, testLockHeight, 0},
		{"a refund past the lock height, the claim asked at its own rate", testLockHeight + 1, refund, ClaimSequence, testLockHeight, testFeeRate},
		{"a refund under a later lock time", testLockHeight + 9, refund, ClaimSequence, testLockHeight + 9, 0},
		{"a refund under a lock time of 1", testLockHeight, refund, ClaimSequence, 1, 0},
		{"a claim in another form, which sets a lock time", testLockHeight - 1, claim, ClaimSequence, testLockHeight - 1, 0},
		{"a claim in another form, which signals and sets no lock time", testLockHeight - 1, claim, RefundSequence, 0, 0},
	} {
		b := newBench(t)
		b.node.info.Blocks, b.node.info.Headers = c.tip, c.tip
		b.node.mempoolSpends = true
		b.node.estimate = rpc.FeeEstimate{NodeRate: types.RecommendedFeeRate, Rate: types.RecommendedFeeRate, Blocks: 2}
		waiting := reformed(c.spend(b), c.sequence, c.lockTime)
		b.node.spender = held(waiting, testFundedValue-waiting.Outputs[0].Value, false)
		got, err := ClaimPublicSecret(ctx, b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, b.preimage,
			Spend{PayToAddress: b.payee.addr, FeeRate: c.asked}, b.keep)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if err := VerifySpend(got, b.p, testFundedValue); err != nil {
			t.Errorf("%s: the claim does not verify: %v", c.name, err)
		}
		fee := testFundedValue - got.Outputs[0].Value
		if !nodeTakesReplacement(fee, got.VSize(), b.node.spender.Entry) {
			t.Errorf("%s: the claim pays %d for %d virtual bytes, and the node keeps the waiting spend of %d for %d", c.name, fee, got.VSize(), b.node.spender.Entry.Fee, b.node.spender.Entry.Size)
		}
		if priced := largestForm(got).VSize() + tx.FeeMarginVBytes; floorRule(fee-priced, priced, got.VSize(), b.node.spender.Entry) {
			t.Errorf("%s: the claim pays %d, one shor a vB more than the floor would", c.name, fee)
		}
		if len(b.record) != 1 || len(b.node.sent) != 1 || b.node.sent[0] != got.SerializeHex() {
			t.Errorf("%s: %d records and %d broadcasts, want the claim recorded and sent once", c.name, len(b.record), len(b.node.sent))
		}
	}
}

// The claim of a public secret cannot replace every waiting spend: a claim,
// which neither signals replacement nor sets a lock time, a refund whose fees
// leave the claim's output below its floor, and one whose rate passes the
// claim's ceiling. Each is refused with ErrNoReplacement and nothing is
// recorded or sent. The lock time decides and not the kind of the spend: a
// refund's bytes with a lock time of zero and no signal are refused like a
// claim. A spend the node names that does not spend the output is a transient
// answer.
func TestAPublicSecretClaimRefusesWhatItCannotReplace(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name  string
		setup func(b *bench) *rpc.MempoolSpend
		want  error
	}{
		{"a waiting claim", func(b *bench) *rpc.MempoolSpend {
			claim := b.claim(t)
			return held(claim, testFundedValue-claim.Outputs[0].Value, false)
		}, ErrNoReplacement},
		{"a refund's bytes with no signal and a lock time of zero", func(b *bench) *rpc.MempoolSpend {
			refund := reformed(b.refund(t), ClaimSequence, 0)
			return held(refund, testFundedValue-refund.Outputs[0].Value, false)
		}, ErrNoReplacement},
		{"a refund that does not signal, whose fees leave the claim below its floor", func(b *bench) *rpc.MempoolSpend {
			refund := reformed(b.refund(t), ClaimSequence, testLockHeight)
			return held(refund, testFundedValue-2*tx.SoftDustLimit, false)
		}, ErrNoReplacement},
		{"a refund whose fees leave the claim below its floor", func(b *bench) *rpc.MempoolSpend {
			refund := b.refund(t)
			return held(refund, testFundedValue-2*tx.SoftDustLimit, false)
		}, ErrNoReplacement},
		{"a refund above the claim's ceiling", func(b *bench) *rpc.MempoolSpend {
			refund := b.refund(t)
			return held(refund, 3*tx.MaxFeeRateShorsPerVB/2*refund.VSize(), false)
		}, ErrNoReplacement},
		{"a transaction that spends another output", func(b *bench) *rpc.MempoolSpend {
			refund := b.refund(t)
			w := held(refund, testFundedValue-refund.Outputs[0].Value, false)
			other := clone(refund)
			other.Inputs[0].Vout++
			w.Hex = other.SerializeHex()
			return w
		}, rpc.ErrTransient},
		{"no transaction read", func(*bench) *rpc.MempoolSpend { return nil }, rpc.ErrTransient},
	} {
		b := newBench(t)
		b.node.info.Blocks, b.node.info.Headers = testLockHeight+1, testLockHeight+1
		b.node.mempoolSpends = true
		b.node.spender = c.setup(b)
		got, err := ClaimPublicSecret(ctx, b.node, b.party(b.payee), b.terms, b.funded.TxID, b.funded.Vout, b.preimage,
			Spend{PayToAddress: b.payee.addr, FeeRate: testFeeRate}, b.keep)
		if !errors.Is(err, c.want) || got != nil || len(b.record) != 0 || len(b.node.sent) != 0 {
			t.Errorf("%s: got %v (transaction returned: %v, %d records, %d broadcasts), want %v and nothing sent", c.name, err, got != nil, len(b.record), len(b.node.sent), c.want)
		}
	}
}

// replacementFloor against the node's rule: at the floor a spend priced at
// priced virtual bytes and sent at own replaces the waiting one, and one shor
// a vB below it fails floorRule. A waiting rate past BulkFeeRate and a size below
// one give a floor every ceiling refuses.
func TestTheReplacementFloorIsTheLeastRateTheNodeTakes(t *testing.T) {
	for _, c := range []struct {
		name        string
		waiting     rpc.MempoolEntry
		priced, own int64
	}{
		{"a refund at 1,000 held at its size", rpc.MempoolEntry{Size: 1_389, ModifiedFee: 1_667_000, DescendantFees: 1_667_000}, 1_676, 1_397},
		{"the same held in its largest form", rpc.MempoolEntry{Size: 1_666, ModifiedFee: 1_667_000, DescendantFees: 1_667_000}, 1_676, 1_397},
		{"a refund with a child that pays", rpc.MempoolEntry{Size: 1_389, ModifiedFee: 1_667_000, DescendantFees: 3_000_000}, 1_676, 1_397},
		{"a refund at 500,000", rpc.MempoolEntry{Size: 1_389, ModifiedFee: 833_500_000, DescendantFees: 833_500_000}, 1_676, 1_397},
		{"a refund over a refund", rpc.MempoolEntry{Size: 1_389, ModifiedFee: 1_667_000, DescendantFees: 1_667_000}, 1_667, 1_389},
		{"a refund lowered by a delta below zero", rpc.MempoolEntry{Size: 1_389, ModifiedFee: -5_000, DescendantFees: -5_000}, 1_667, 1_389},
	} {
		floor := replacementFloor(c.waiting.DescendantFees, c.waiting.ModifiedFee, c.waiting.Size, c.priced, c.own)
		if !nodeTakesReplacement(floor*c.priced, c.own, c.waiting) {
			t.Errorf("%s: at the floor, %d shors a vB, the node keeps the waiting spend", c.name, floor)
		}
		if floor > 1 && floorRule((floor-1)*c.priced, c.priced, c.own, c.waiting) {
			t.Errorf("%s: one shor a vB below the floor, %d, the node takes the spend", c.name, floor-1)
		}
	}
	for _, c := range []struct {
		name                           string
		conflicting, fee, size, priced int64
	}{
		{"a waiting rate past BulkFeeRate", 2_000_000_000, 2_000_000_000, 1_389, 1_676},
		{"fees past tx.MaxMoney", tx.MaxMoney + 1, 1_000, 1_389, 1_676},
		{"a size of zero", 1_000, 1_000, 0, 1_676},
	} {
		if got := replacementFloor(c.conflicting, c.fee, c.size, c.priced, 1_397); got != math.MaxInt64 {
			t.Errorf("%s: floor %d, want math.MaxInt64", c.name, got)
		}
	}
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
