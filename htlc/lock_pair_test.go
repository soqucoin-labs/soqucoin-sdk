// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package htlc

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
)

// litecoinLock is an initiator's lock on Litecoin read now, left blocks
// above that chain's tip.
func litecoinLock(left int64) *lockpair.Lock {
	return &lockpair.Lock{Chain: lockpair.Litecoin, LockHeight: 5_000 + left, Tip: 5_000, ReadAt: time.Now()}
}

// Fund states the party's role: first, or second against the initiator's
// lock. Neither or both is refused before the node is asked.
func TestFundRequiresTheRole(t *testing.T) {
	for name, edit := range map[string]func(*Funding){
		"neither": func(f *Funding) { f.First = false },
		"both":    func(f *Funding) { f.Initiator = litecoinLock(1_000) },
	} {
		b := newBench(t)
		f := b.funding()
		edit(&f)
		terms := b.terms
		terms.Params.LockHeight = testTip + 1
		if _, _, err := Fund(context.Background(), b.node, b.party(b.payer), terms, f, b.keep); !errors.Is(err, ErrRole) || b.node.calls != 0 {
			t.Errorf("%s: got %v after %d chain reads, want ErrRole before the node is asked", name, err, b.node.calls)
		}
		b.quiet(t, name)
	}
}

// A second funder's SOQ lock 600 blocks ahead against the initiator's
// Litecoin lock 200 blocks ahead, about 500 minutes, ends after it: the
// initiator could claim it late and refund its own. Fund refuses before the
// signer is asked. The SOQ side needs (600 + 10) * 90 + 3,600 = 58,500
// seconds, and a Litecoin lock x blocks ahead gives (x - 18) * 120: 506
// blocks pass and 505 do not.
func TestFundSecondRefusesALockThatEndsAfterTheInitiators(t *testing.T) {
	for _, c := range []struct {
		left int64
		want error
	}{{200, lockpair.ErrPair}, {505, lockpair.ErrPair}, {506, nil}} {
		b := newBench(t)
		f := b.funding()
		f.First, f.Initiator = false, litecoinLock(c.left)
		terms := b.terms
		terms.Params.LockHeight = testTip + 600
		_, _, err := Fund(context.Background(), b.node, b.party(b.payer), terms, f, b.keep)
		if !errors.Is(err, c.want) {
			t.Errorf("Litecoin %d blocks: got %v, want %v", c.left, err, c.want)
		}
		if c.want != nil {
			b.quiet(t, "a refused pair")
		} else if len(b.node.sent) != 1 {
			t.Errorf("Litecoin %d blocks: %d sent, want the funding sent", c.left, len(b.node.sent))
		}
	}
}

// The record is not bounded in time, so the pair is checked again after it.
// The pair at 506 Litecoin blocks has 60 seconds to spare; a record that
// takes two minutes, shown by moving the initiator's read time back, leaves
// the signed funding unsent beside lockpair.ErrPair.
func TestFundSecondChecksThePairAgainAfterTheRecord(t *testing.T) {
	b := newBench(t)
	f := b.funding()
	f.First, f.Initiator = false, litecoinLock(506)
	terms := b.terms
	terms.Params.LockHeight = testTip + 600
	slow := func(txid, rawHex string) error {
		f.Initiator.ReadAt = f.Initiator.ReadAt.Add(-2 * time.Minute)
		return b.keep(txid, rawHex)
	}
	_, signed, err := Fund(context.Background(), b.node, b.party(b.payer), terms, f, slow)
	if !errors.Is(err, lockpair.ErrPair) || signed == nil || len(b.record) != 1 || len(b.node.sent) != 0 {
		t.Errorf("got %v with %d records and %d sent, want lockpair.ErrPair beside the recorded funding and nothing sent", err, len(b.record), len(b.node.sent))
	}
}
