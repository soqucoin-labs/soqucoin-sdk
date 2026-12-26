// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// Row W3-1: once a claim of lock R is signed, the party sends no refund of
// lock I while lock R is unspent. The attack it stands for is the party's
// own: its node drops the claim, it takes lock I back at its height, and the
// claim confirms afterwards from another node's mempool, so the party holds
// both coins and a responder that was away holds none. The swap shows
// attention, and lock I is taken back once another's spend took lock R at
// its depth.
func TestNoRefundOfLockIWhileASignedClaimCanLand(t *testing.T) {
	// dropped brings a swap to a claim that was sent and that the party's node
	// no longer holds, with both lock heights passed. No pass read the claim.
	dropped := func(t *testing.T) (*bench, Found, Spent) {
		t.Helper()
		b, lock := atClaim(t, soqForLitecoin)
		claim := b.r.spends[outpoint(lock)]
		b.r.evict(lock)
		b.i.tip, b.r.tip = b.terms.Initiator.LockHeight+3, b.terms.Responder.LockHeight+1
		for range 3 {
			b.want(StateAttention)
		}
		if len(b.i.events) != 1 || len(b.r.sent) != 0 {
			t.Fatalf("with a signed claim and lock R unspent, chain I was sent %v and chain R %d recorded claims", b.i.events, len(b.r.sent))
		}
		return b, lock, claim
	}
	t.Run("the claim confirms after all: complete, and no refund was sent", func(t *testing.T) {
		b, lock, claim := dropped(t)
		claim.Height, claim.Block = b.r.tip, blockHash(b.r.tip)
		b.r.spends[outpoint(lock)] = claim
		b.want(StateClaimed)
		b.r.mine(b.r.depth - 1)
		b.want(ClosedComplete)
		if len(b.i.events) != 1 {
			t.Fatalf("the party holds lock R and sent a refund of lock I: %v", b.i.events)
		}
	})
	t.Run("the responder's refund takes lock R: lock I is taken back once that refund is at its depth", func(t *testing.T) {
		b, lock, _ := dropped(t)
		b.r.spends[outpoint(lock)] = Spent{TxID: txRefund, Height: b.r.tip, Block: blockHash(b.r.tip)}
		b.r.mine(b.r.depth - 2)
		b.want(StateAttention) // one block below its depth
		if len(b.i.events) != 1 {
			t.Fatalf("a refund of lock I went before the refund of lock R was at its depth: %v", b.i.events)
		}
		b.r.mine(1)
		b.want(StateRefunding)
		b.i.mine(b.i.depth)
		b.want(ClosedRefunded)
	})
	t.Run("the spend of lock R is not read: no refund", func(t *testing.T) {
		b, _, _ := dropped(t)
		b.r.fail["spend"] = errScripted
		if state, err := b.m.Step(context.Background(), b.id); !errors.Is(err, errScripted) || state != StateAttention || len(b.i.events) != 1 {
			t.Fatalf("state %q, %v; chain I was sent %v", state, err, b.i.events)
		}
	})
}

// A secret a chain showed stays public when the spend that showed it leaves
// the node: the responder has read it and can take lock I. The record holds
// the spend from the pass that read it, and the claim of lock R goes with no
// margin from then on.
func TestASecretAChainShowedStaysPublic(t *testing.T) {
	t.Run("the party's own claim, dropped by its node past the margin", func(t *testing.T) {
		b, lock := atClaim(t, soqForLitecoin)
		b.r.stuck = true
		b.want(StateClaimed) // the node holds the claim
		r := b.rec()
		if seen := r.last(LockR, EntrySecretSeen); seen == nil || seen.TxID != b.r.spends[outpoint(lock)].TxID {
			t.Fatalf("the record does not hold the spend that showed the secret: %v", b.kinds())
		}
		raw := r.Claims[r.last(LockR, EntryClaim).TxID]
		b.r.evict(lock)
		b.r.tip = b.terms.Responder.LockHeight - 17 // one block past the margin
		b.want(StateClaiming)
		b.want(StateClaimed)
		// The recorded bytes went with no margin; they go once more before the raise.
		if len(b.r.sent) == 0 || b.r.sent[0] != raw || b.secrets() != 1 || b.r.calls["signed:claim"] != 1 {
			t.Fatalf("chain R was sent %d recorded claims; the secret was handed to %d calls; the record holds %v", len(b.r.sent), b.secrets(), b.kinds())
		}
	})
	t.Run("the responder's claim of lock I, gone from the node before the party's claim went", func(t *testing.T) {
		b, raw := stoppedAtClaim(t)
		own := b.i.outs[LockI][0]
		b.r.tip = b.terms.Responder.LockHeight - 17
		b.i.spends[outpoint(own)] = Spent{TxID: txClaim, Secret: b.rec().Secret}
		b.r.fail["send"], b.r.fail["claim-public"] = errScripted, errScripted
		if err := b.stepErr(); !errors.Is(err, errScripted) {
			t.Fatalf("Step: %v, want the node's refusal", err)
		}
		if seen := b.rec().last(LockI, EntrySecretSeen); seen == nil || seen.TxID != txClaim {
			t.Fatalf("the record does not hold the spend of lock I that showed the secret: %v", b.kinds())
		}
		b.r.fail = map[string]error{}
		delete(b.i.spends, outpoint(own))
		b.want(StateClaiming)
		if !slices.Equal(b.r.sent, []string{raw}) {
			t.Fatalf("chain R was sent %d recorded claims once the spend of lock I had left the node", len(b.r.sent))
		}
	})
}

// Two outputs pay the script of lock I: one more than the party funded, or a
// second funding after an entry was lost. No secret is shown, and from the
// lock height both are taken back, the second once the refund of the first is
// at its depth. The swap closes when the last is back.
func TestTwoOutputsOfLockIAreBothTakenBack(t *testing.T) {
	b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	second := b.locked()
	second.TxID = txFunding
	b.i.outs[LockI] = append(b.i.outs[LockI], second)
	b.lockR(b.offer.Wants.Amount, b.r.depth) // a lock R that passes
	b.want(StateAttention)
	b.i.tip = b.terms.Initiator.LockHeight
	b.want(StateRefunding)
	b.i.mine(b.i.depth)
	b.want(StateRefunding) // the first is back at its depth: the second goes
	b.want(StateRefunding) // once a block
	r := b.rec()
	first, next := r.Entries[2], r.Entries[3]
	if b.i.calls["signed:refund"] != 2 || next.Kind != EntryRefund || b.i.spends[outpoint(second)].TxID != next.TxID {
		t.Fatalf("%d refunds signed; the record holds %v", b.i.calls["signed:refund"], b.kinds())
	}
	if strings.Contains(next.Raw, hex.EncodeToString([]byte(first.Raw))) {
		t.Fatal("the refund of the second output was built to take the place of the first output's refund")
	}
	b.i.mine(b.i.depth - 1)
	b.want(StateAttention) // the second refund is in a block, one below its depth
	b.i.mine(1)
	b.want(ClosedRefunded)
	if b.secrets() != 0 || len(b.r.events) != 0 {
		t.Fatalf("the secret was handed to %d calls; chain R was sent %v", b.secrets(), b.r.events)
	}
}

// After a completed swap the responder claims one of two outputs of lock I.
// The other is taken back once the period has passed.
func TestTheSecondOutputOfLockIIsTakenBackAfterACompletedSwap(t *testing.T) {
	b, _ := atClaim(t, soqForLitecoin)
	b.r.mine(b.r.depth)
	b.want(ClosedComplete)
	own := b.i.outs[LockI][0]
	second := own
	second.TxID = txFunding
	b.i.outs[LockI] = append(b.i.outs[LockI], second)
	b.i.tip = b.terms.Initiator.LockHeight + 50
	b.i.spends[outpoint(own)] = Spent{TxID: txClaim, Secret: b.rec().Secret, Height: b.i.tip - 40, Block: blockHash(b.i.tip - 40)}
	b.clock = b.clock.Add(DefaultPeriod - time.Second)
	b.want(ClosedComplete)
	if len(b.i.events) != 1 {
		t.Fatalf("a refund went before the period ended: %v", b.i.events)
	}
	b.clock = b.clock.Add(time.Second)
	b.want(ClosedComplete)
	if !slices.Equal(b.i.events, []string{"fund", "refund"}) || b.i.spends[outpoint(second)].TxID == "" {
		t.Fatalf("chain I was sent %v, want a refund of the output the responder left", b.i.events)
	}
}

// A raise that was recorded and never sent names a transaction no node holds.
// Its bytes go before the next raise names it; without them every later
// raise is refused.
func TestARaiseRecordedAndNeverSentGoesBeforeTheNext(t *testing.T) {
	for _, chain := range []lockpair.Chain{lockpair.Litecoin, lockpair.Bitcoin} {
		t.Run(string(chain), func(t *testing.T) {
			b, _ := atClaim(t, [2]lockpair.Chain{lockpair.Soqucoin, chain})
			b.r.stuck = true
			b.want(StateClaimed)
			b.r.mine(1)
			b.r.stop["raise"] = true
			if err := b.stepErr(); !errors.Is(err, errStopped) {
				t.Fatalf("Step: %v, want the stop", err)
			}
			b.r.stop["raise"] = false
			b.restart()
			r := b.rec()
			raise := r.Entries[len(r.Entries)-1]
			b.want(StateClaimed) // the block the raise was signed in
			b.r.mine(1)
			b.want(StateClaimed)
			if recorded := raise.Raw + r.Claims[raise.TxID]; len(b.r.sent) != 2 || b.r.sent[1] != recorded || len(b.r.raised) != 2 || b.r.raised[1] != raise.TxID {
				t.Fatalf("chain R was sent %d recorded transactions and asked to raise %v, want the recorded raise sent and then named", len(b.r.sent), b.r.raised)
			}
		})
	}
}

// The party's depth may be above the one its leg audits at. The first show
// waits for the party's depth on both locks, counted by the machine from the
// tips of the pass.
func TestADepthAboveTheLegsOwnHoldsTheFirstShow(t *testing.T) {
	t.Run("lock R", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.m.R.Depth = b.r.depth + 8
		b.locked()
		b.lockR(b.offer.Wants.Amount, b.r.depth) // at the leg's depth
		b.r.mine(7)
		b.want(StateLocked) // one block below the party's
		if b.secrets() != 0 || slices.Contains(b.kinds(), EntryClaimIntent) {
			t.Fatalf("the secret was shown for a lock R below the party's depth: %v", b.kinds())
		}
		b.r.mine(1)
		b.want(StateClaiming)
	})
	t.Run("lock I", func(t *testing.T) {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.m.I.Depth = b.i.depth + 5
		b.locked()
		b.lockR(b.offer.Wants.Amount, b.r.depth)
		b.i.mine(4)
		b.want(StateLocked) // one block below the party's
		if b.secrets() != 0 || slices.Contains(b.kinds(), EntryClaimIntent) {
			t.Fatalf("the secret was shown with lock I below the party's depth: %v", b.kinds())
		}
		b.i.mine(1)
		b.want(StateClaiming)
	})
}

// A leg answers for the side a reading is for. With the two legs crossed, or
// a leg of another network of its chain, no terms leave the machine and no
// pass acts.
func TestALegOfAnotherChainGivesNoTip(t *testing.T) {
	ctx := context.Background()
	b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	cross := func() { b.m.I.Leg, b.m.R.Leg = b.m.R.Leg, b.m.I.Leg }
	cross()
	if _, err := b.m.Take(ctx, b.offer, b.req); !errors.Is(err, errOtherChain) {
		t.Fatalf("Take with the two legs crossed: %v, want the leg's refusal", err)
	}
	if ids, _ := b.m.Store.List(); len(ids) != 0 {
		t.Fatal("a take with the legs crossed left a record")
	}
	cross()
	b.take()
	cross()
	if err := b.stepErr(); !errors.Is(err, errOtherChain) || len(b.i.events)+len(b.r.events)+len(b.kinds()) != 0 {
		t.Fatalf("Step with the two legs crossed: %v; the record holds %v", err, b.kinds())
	}

	b = newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	b.offer.Gives.Network = types.Mainnet.GenesisHash
	for hash, name := range networks[lockpair.Litecoin] {
		if name == mainnet {
			b.offer.Wants.Network = hash
		}
	}
	if b.offer.Gives.Network == genesis[lockpair.Soqucoin] || b.offer.Wants.Network == genesis[lockpair.Litecoin] {
		t.Fatal("the case needs a second network of each chain")
	}
	b.req.OfferID, _ = b.offer.ID()
	if _, err := b.m.Take(ctx, b.offer, b.req); !errors.Is(err, errOtherChain) {
		t.Fatalf("Take of an offer on another network of the leg's chain: %v, want the leg's refusal", err)
	}
}
