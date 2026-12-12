// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package htlc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// pastLock is a bench whose tip is one block past the lock height, with the
// node's estimate at the recommended rate and the payer's last refund at
// rate.
func pastLock(t *testing.T, rate int64) (*bench, *tx.Transaction) {
	t.Helper()
	b := newBench(t)
	b.node.info.Blocks, b.node.info.Headers = testLockHeight+1, testLockHeight+1
	b.node.estimate = rpc.FeeEstimate{NodeRate: types.RecommendedFeeRate, Rate: types.RecommendedFeeRate, Blocks: 2}
	last, err := BuildRefund(b.p, b.funded, b.payer.addr, rate, b.m, b.payer.addr)
	if err != nil {
		t.Fatal(err)
	}
	return b, last
}

// paidAbove requires a refund RefundAgain sent to verify, to be recorded and
// sent once, and to pay at least the fees of what it follows and 10 shors a
// vB of its priced size, at a higher rate as the node compares rates.
func paidAbove(t *testing.T, name string, b *bench, refund *tx.Transaction, above rpc.MempoolEntry) {
	t.Helper()
	if err := VerifySpend(refund, b.p, testFundedValue); err != nil {
		t.Fatalf("%s: the refund does not verify: %v", name, err)
	}
	if len(refund.Inputs[0].WitnessData) != refundItems {
		t.Fatalf("%s: the spend sent is not a refund", name)
	}
	fee := testFundedValue - refund.Outputs[0].Value
	priced := largestForm(refund).VSize() + tx.FeeMarginVBytes
	if !floorRule(fee, priced, refund.VSize(), above) {
		t.Errorf("%s: the refund pays %d for %d virtual bytes (%d priced) over %d for %d", name, fee, refund.VSize(), priced, above.DescendantFees, above.Size)
	}
	if len(b.record) != 1 || len(b.node.sent) != 1 || b.node.sent[0] != refund.SerializeHex() {
		t.Errorf("%s: %d records and %d broadcasts, want the refund recorded and sent once", name, len(b.record), len(b.node.sent))
	}
}

// entryOf is the mempool entry of a spend that paid paid, at its own size.
func entryOf(spend *tx.Transaction, paid int64) rpc.MempoolEntry {
	return held(spend, paid, false).Entry
}

// A refund that left every mempool is not announced again under its id, so
// the next one pays more than the last and has a new id, whether the node's
// mempool holds nothing or a refund of the payer's own.
func TestRefundAgainSendsAboveTheLastRefund(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name    string
		rate    int64 // the last refund's
		asked   int64 // RefundAgain's; zero takes the estimate
		waiting int64 // the rate of a refund the mempool holds; zero for none
	}{
		{"nothing waits, the last at the estimate", types.RecommendedFeeRate, 0, 0},
		{"nothing waits, the last at 50,000", 50_000, 0, 0},
		{"nothing waits, a rate asked above the floor", types.RecommendedFeeRate, 20_000, 0},
		{"the last refund waits", types.RecommendedFeeRate, 0, types.RecommendedFeeRate},
		{"an earlier refund at a higher rate waits", types.RecommendedFeeRate, 0, 30_000},
	} {
		b, last := pastLock(t, c.rate)
		paid := testFundedValue - last.Outputs[0].Value
		above := entryOf(last, paid)
		if c.waiting > 0 {
			waiting := last
			if c.waiting != c.rate {
				var err error
				if waiting, err = BuildRefund(b.p, b.funded, b.payee.addr, c.waiting, b.m, b.payer.addr); err != nil {
					t.Fatal(err)
				}
			}
			b.node.mempoolSpends = true
			b.node.spender = held(waiting, testFundedValue-waiting.Outputs[0].Value, false)
			if b.node.spender.Entry.Fee > paid {
				above = b.node.spender.Entry
			}
		}
		refund, secret, err := RefundAgain(ctx, b.node, b.party(b.payer), b.p, last, Spend{PayToAddress: b.payer.addr, FeeRate: c.asked}, b.keep)
		if err != nil || secret != ([32]byte{}) {
			t.Fatalf("%s: %v, secret %x", c.name, err, secret)
		}
		if refund.TxID() == last.TxID() {
			t.Fatalf("%s: the refund has the last one's id", c.name)
		}
		paidAbove(t, c.name, b, refund, above)
		if fee := testFundedValue - refund.Outputs[0].Value; c.asked > 0 && fee < c.asked*(largestForm(refund).VSize()+tx.FeeMarginVBytes) {
			t.Errorf("%s: the refund pays %d, below the rate asked", c.name, fee)
		}
		if want := []bool{true, c.waiting == 0}; !slices.Equal(b.node.withMempool, want) {
			t.Errorf("%s: the output was read with the mempool %v, want %v: the waiting spend, then the value", c.name, b.node.withMempool, want)
		}
	}
}

// A claim that waits in the payer's node shows the secret: RefundAgain sends
// nothing and returns it, and WaitingSecret reads it too.
func TestRefundAgainReturnsTheSecretOfAWaitingClaim(t *testing.T) {
	ctx := context.Background()
	b, last := pastLock(t, types.RecommendedFeeRate)
	claim, err := BuildClaim(b.p, b.funded, b.preimage, b.payee.addr, 5*types.RecommendedFeeRate, b.m, b.payee.addr)
	if err != nil {
		t.Fatal(err)
	}
	b.node.mempoolSpends = true
	b.node.spender = held(claim, testFundedValue-claim.Outputs[0].Value, false)
	// The secret needs no fee estimate: a node that cannot give one still
	// gives the claim.
	b.node.estimateErr = errors.New("no estimate")
	refund, secret, err := RefundAgain(ctx, b.node, b.party(b.payer), b.p, last, Spend{PayToAddress: b.payer.addr}, b.keep)
	if !errors.Is(err, ErrClaimWaiting) || refund != nil || secret != b.preimage {
		t.Fatalf("got %v, %v, secret %x; want ErrClaimWaiting with the secret %x", refund, err, secret, b.preimage)
	}
	if len(b.node.targets) != 0 {
		t.Errorf("the estimate was asked for %v before the waiting claim was read", b.node.targets)
	}
	b.quiet(t, "a claim waits")

	got, spender, err := WaitingSecret(ctx, b.node, b.p, b.funded.TxID, b.funded.Vout)
	if err != nil || got != b.preimage || spender != claim.TxID() {
		t.Fatalf("WaitingSecret: %x from %s, %v; want the secret from %s", got, spender, err, claim.TxID())
	}
}

// A claim may spend the contract's output from any of its inputs: the payee
// orders them. The secret is read from the input that spends the outpoint.
func TestAWaitingClaimWithTheContractInputSecond(t *testing.T) {
	ctx := context.Background()
	b, last := pastLock(t, types.RecommendedFeeRate)
	claim, err := BuildClaim(b.p, b.funded, b.preimage, b.payee.addr, 5*types.RecommendedFeeRate, b.m, b.payee.addr)
	if err != nil {
		t.Fatal(err)
	}
	// Another output of the payee's, first, with a witness that shows no
	// secret of this contract.
	other := tx.TxInput{Vout: 7, Sequence: RefundSequence, WitnessData: [][]byte{make([]byte, 2421), make([]byte, 1312)}}
	other.TxID[0] = 0xaa
	two := *claim
	two.Inputs = []tx.TxInput{other, claim.Inputs[0]}
	b.node.mempoolSpends = true
	b.node.spender = held(&two, testFundedValue-claim.Outputs[0].Value, false)

	refund, secret, err := RefundAgain(ctx, b.node, b.party(b.payer), b.p, last, Spend{PayToAddress: b.payer.addr}, b.keep)
	if !errors.Is(err, ErrClaimWaiting) || refund != nil || secret != b.preimage {
		t.Errorf("RefundAgain: refund %v, %v, secret %x; want ErrClaimWaiting with the secret %x", refund != nil, err, secret, b.preimage)
	}
	b.quiet(t, "a claim with the contract input second")
	got, spender, err := WaitingSecret(ctx, b.node, b.p, b.funded.TxID, b.funded.Vout)
	if err != nil || got != b.preimage || spender != two.TxID() {
		t.Errorf("WaitingSecret: %x from %s, %v; want the secret from %s", got, spender, err, two.TxID())
	}
}

func TestRefundAgainRefusals(t *testing.T) {
	ctx := context.Background()
	other := func(b *bench) Params {
		p := b.p
		p.Hash = sha256.Sum256([]byte("another contract"))
		return p
	}
	for _, c := range []struct {
		name  string
		set   func(*bench, *tx.Transaction) (Party, Params, *tx.Transaction, Spend)
		want  error
		asked bool // the node is asked before the refusal
	}{
		{"no last refund", func(b *bench, _ *tx.Transaction) (Party, Params, *tx.Transaction, Spend) {
			return b.party(b.payer), b.p, nil, Spend{PayToAddress: b.payer.addr}
		}, ErrSpendForm, false},
		{"a claim as the last refund", func(b *bench, _ *tx.Transaction) (Party, Params, *tx.Transaction, Spend) {
			claim, err := BuildClaim(b.p, b.funded, b.preimage, b.payee.addr, testFeeRate, b.m, b.payee.addr)
			if err != nil {
				t.Fatal(err)
			}
			return b.party(b.payer), b.p, claim, Spend{PayToAddress: b.payer.addr}
		}, ErrSpendForm, false},
		{"a negative rate", func(b *bench, last *tx.Transaction) (Party, Params, *tx.Transaction, Spend) {
			return b.party(b.payer), b.p, last, Spend{PayToAddress: b.payer.addr, FeeRate: -1}
		}, tx.ErrInvalidAmount, false},
		{"the payee as the party", func(b *bench, last *tx.Transaction) (Party, Params, *tx.Transaction, Spend) {
			return b.party(b.payee), b.p, last, Spend{PayToAddress: b.payer.addr}
		}, ErrWrongKey, false},
		{"the tip below the lock height", func(b *bench, last *tx.Transaction) (Party, Params, *tx.Transaction, Spend) {
			b.node.info.Blocks, b.node.info.Headers = testLockHeight-1, testLockHeight-1
			return b.party(b.payer), b.p, last, Spend{PayToAddress: b.payer.addr}
		}, ErrBeforeLockHeight, true},
		{"a block spends the output", func(b *bench, last *tx.Transaction) (Party, Params, *tx.Transaction, Spend) {
			b.node.out = nil
			return b.party(b.payer), b.p, last, Spend{PayToAddress: b.payer.addr}
		}, ErrNotFunded, true},
		{"another script at the outpoint", func(b *bench, last *tx.Transaction) (Party, Params, *tx.Transaction, Spend) {
			b.node.out.ScriptPubKey.Hex = "5120" + b.funded.TxID
			return b.party(b.payer), b.p, last, Spend{PayToAddress: b.payer.addr}
		}, ErrFundedOutput, true},
		{"a refund of another contract", func(b *bench, last *tx.Transaction) (Party, Params, *tx.Transaction, Spend) {
			p := other(b)
			script, err := p.OutputScript()
			if err != nil {
				t.Fatal(err)
			}
			b.node.out.ScriptPubKey.Hex = hex.EncodeToString(script)
			return b.party(b.payer), p, last, Spend{PayToAddress: b.payer.addr}
		}, ErrSpendForm, true},
		{"the last refund at the ceiling", func(b *bench, _ *tx.Transaction) (Party, Params, *tx.Transaction, Spend) {
			last, err := BuildRefund(b.p, b.funded, b.payer.addr, tx.MaxFeeRateShorsPerVB, b.m, b.payer.addr)
			if err != nil {
				t.Fatal(err)
			}
			return b.party(b.payer), b.p, last, Spend{PayToAddress: b.payer.addr}
		}, tx.ErrFeeTooHigh, true},
	} {
		b, last := pastLock(t, types.RecommendedFeeRate)
		party, p, l, s := c.set(b, last)
		refund, secret, err := RefundAgain(ctx, b.node, party, p, l, s, b.keep)
		if !errors.Is(err, c.want) || refund != nil || secret != ([32]byte{}) {
			t.Errorf("%s: got %v, %v; want %v", c.name, refund, err, c.want)
		}
		if asked := b.node.calls > 0; asked != c.asked {
			t.Errorf("%s: the node was asked %d times", c.name, b.node.calls)
		}
		b.quiet(t, c.name)
	}

	// With Bulk the ceiling is BulkFeeRate, and the refund above the last at
	// the limits of package tx is sent.
	b, _ := pastLock(t, types.RecommendedFeeRate)
	last, err := BuildRefund(b.p, b.funded, b.payer.addr, tx.MaxFeeRateShorsPerVB, b.m, b.payer.addr)
	if err != nil {
		t.Fatal(err)
	}
	refund, _, err := RefundAgain(ctx, b.node, b.party(b.payer), b.p, last, Spend{PayToAddress: b.payer.addr, Bulk: true}, b.keep)
	if err != nil {
		t.Fatalf("with Bulk over a last refund at the ceiling of package tx: %v", err)
	}
	paidAbove(t, "with Bulk", b, refund, entryOf(last, testFundedValue-last.Outputs[0].Value))
}

func TestWaitingSecret(t *testing.T) {
	ctx := context.Background()
	b := newBench(t)
	if _, _, err := WaitingSecret(ctx, b.node, b.p, "0x"+b.funded.TxID, b.funded.Vout); !errors.Is(err, ErrOutpoint) || b.node.calls != 0 {
		t.Errorf("a malformed id: %v after %d calls, want ErrOutpoint before the node is asked", err, b.node.calls)
	}
	if _, _, err := WaitingSecret(ctx, b.node, b.p, b.funded.TxID, b.funded.Vout); !errors.Is(err, ErrNoSpend) {
		t.Errorf("nothing waits: %v, want ErrNoSpend", err)
	}
	b.node.out = nil
	// The node answers the same for an output a block spends and for one no
	// transaction made: neither is answered as a spend in a block.
	if _, _, err := WaitingSecret(ctx, b.node, b.p, b.funded.TxID, b.funded.Vout); !errors.Is(err, ErrNotFunded) || errors.Is(err, ErrSpent) {
		t.Errorf("no output and no spend waits: %v, want ErrNotFunded", err)
	}

	b = newBench(t)
	b.node.mempoolSpends = true
	refund, err := BuildRefund(b.p, b.funded, b.payer.addr, testFeeRate, b.m, b.payer.addr)
	if err != nil {
		t.Fatal(err)
	}
	b.node.spender = held(refund, testFundedValue-refund.Outputs[0].Value, false)
	if _, spender, err := WaitingSecret(ctx, b.node, b.p, b.funded.TxID, b.funded.Vout); !errors.Is(err, ErrNoSecret) || spender != refund.TxID() {
		t.Errorf("a refund waits: %s, %v; want ErrNoSecret with %s", spender, err, refund.TxID())
	}

	// The secret is taken by its hash alone: a claim of another contract that
	// spends the outpoint shows a preimage, and not of this hash.
	p := b.p
	other := sha256.Sum256([]byte("another preimage"))
	p.Hash = sha256.Sum256(other[:])
	claim, err := BuildClaim(p, b.funded, other, b.payee.addr, testFeeRate, b.m, b.payee.addr)
	if err != nil {
		t.Fatal(err)
	}
	b.node.spender = held(claim, testFundedValue-claim.Outputs[0].Value, false)
	if secret, _, err := WaitingSecret(ctx, b.node, b.p, b.funded.TxID, b.funded.Vout); !errors.Is(err, ErrNoSecret) || secret != ([32]byte{}) {
		t.Errorf("a claim of another hash waits: %x, %v; want ErrNoSecret", secret, err)
	}
}

// A funding no block holds yet is not a spent output: with nothing waiting it
// is refunded as Refund refunds it, a refund waiting on it is refused with
// ErrShallow, and a claim waiting on it shows its secret.
func TestAFundingNoBlockHoldsIsNotSpent(t *testing.T) {
	ctx := context.Background()
	b, last := pastLock(t, types.RecommendedFeeRate)
	b.node.inMempoolOnly = true
	refund, _, err := RefundAgain(ctx, b.node, b.party(b.payer), b.p, last, Spend{PayToAddress: b.payer.addr}, b.keep)
	if err != nil {
		t.Fatalf("nothing waits on a funding no block holds: %v", err)
	}
	paidAbove(t, "a funding no block holds", b, refund, entryOf(last, testFundedValue-last.Outputs[0].Value))

	b, last = pastLock(t, types.RecommendedFeeRate)
	b.node.inMempoolOnly, b.node.mempoolSpends = true, true
	b.node.spender = held(last, testFundedValue-last.Outputs[0].Value, false)
	if refund, _, err := RefundAgain(ctx, b.node, b.party(b.payer), b.p, last, Spend{PayToAddress: b.payer.addr}, b.keep); !errors.Is(err, ErrShallow) || refund != nil {
		t.Errorf("a refund waits on a funding no block holds: %v, %v; want ErrShallow", refund, err)
	}
	b.quiet(t, "a refund waits on a funding no block holds")

	claim, err := BuildClaim(b.p, b.funded, b.preimage, b.payee.addr, testFeeRate, b.m, b.payee.addr)
	if err != nil {
		t.Fatal(err)
	}
	b.node.spender = held(claim, testFundedValue-claim.Outputs[0].Value, false)
	if secret, _, err := WaitingSecret(ctx, b.node, b.p, b.funded.TxID, b.funded.Vout); err != nil || secret != b.preimage {
		t.Errorf("a claim waits on a funding no block holds: %x, %v; want the secret", secret, err)
	}
	if _, secret, err := RefundAgain(ctx, b.node, b.party(b.payer), b.p, last, Spend{PayToAddress: b.payer.addr}, b.keep); !errors.Is(err, ErrClaimWaiting) || secret != b.preimage {
		t.Errorf("RefundAgain over that claim: %v, secret %x; want ErrClaimWaiting with the secret", err, secret)
	}
}
