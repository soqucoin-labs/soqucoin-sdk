// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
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
	// dropped brings a swap to a claim that was sent, that the party's node no
	// longer holds and now refuses, with both lock heights passed. No pass read
	// the claim. Each pass tries the claim again and takes nothing back.
	dropped := func(t *testing.T) (*bench, Found, Spent) {
		t.Helper()
		b, lock := atClaim(t, soqForLitecoin)
		claim := b.r.spends[outpoint(lock)]
		b.r.evict(lock)
		b.i.tip, b.r.tip = b.terms.Initiator.LockHeight+3, b.terms.Responder.LockHeight+1
		b.r.fail["send"], b.r.fail["claim-public"] = errScripted, errScripted
		for range 3 {
			if state, err := b.m.Step(context.Background(), b.id); !errors.Is(err, errScripted) || state != StateClaiming {
				t.Fatalf("state %q, %v; want the node's refusal of the claim", state, err)
			}
		}
		if len(b.i.events) != 1 || len(b.r.events) != 1 {
			t.Fatalf("with a signed claim and lock R unspent, chain I was sent %v and chain R %v", b.i.events, b.r.events)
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
// On Litecoin its bytes go before the next raise names it; without them every
// later raise is refused. On Bitcoin a raise is the claim signed again: the
// claim the node holds is raised again, and the recorded one stays unsent.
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
			// The claim goes before the first raise. Before the second go the claim and the
			// child that spends it, and on Bitcoin the claim the node holds, alone and again.
			last, sends, named := raise.Raw+r.Claims[raise.TxID], 3, raise.TxID
			if chain == lockpair.Bitcoin {
				last, sends, named = b.r.sent[0], 2, b.r.raised[0]
			}
			if len(b.r.sent) != sends || b.r.sent[sends-1] != last || len(b.r.raised) != 2 || b.r.raised[1] != named || named == "" {
				t.Fatalf("chain R was sent %d recorded transactions and asked to raise %v", len(b.r.sent), b.r.raised)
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

// A claim a node took has shown the secret, whatever that node holds later:
// the record says so from the pass that sent it, and the claim goes again with
// no margin. The attack it stands for is the wait: the node drops the claim
// before a pass reads it, other nodes hold it, and the responder takes lock I
// with the secret while the party sends nothing more for lock R.
func TestAClaimANodeTookIsSentAgainPastTheMargin(t *testing.T) {
	b, lock := atClaim(t, soqForLitecoin)
	r := b.rec()
	claim := r.last(LockR, EntryClaim)
	if seen := r.last(LockR, EntrySecretSeen); seen == nil || seen.TxID != claim.TxID || b.kinds()[len(b.kinds())-1] != EntrySecretSeen {
		t.Fatalf("the record does not hold the claim as a spend that showed the secret: %v", b.kinds())
	}
	b.r.evict(lock)
	b.r.tip = b.terms.Responder.LockHeight - 17 // one block past the margin
	b.want(StateClaiming)
	if !slices.Equal(b.r.sent, []string{r.Claims[claim.TxID]}) || b.secrets() != 1 {
		t.Fatalf("chain R was sent %d recorded claims; the secret was handed to %d calls", len(b.r.sent), b.secrets())
	}
	b.want(StateClaimed)
	if k := b.kinds(); len(slices.DeleteFunc(slices.Clone(k), func(kind string) bool { return kind != EntrySecretSeen })) != 1 {
		t.Fatalf("the claim is noted as taken once: %v", k)
	}
}

// A claim node R shows is the party's whatever the record says of it: a pass
// that cannot read chain I notes it as public, raises it and closes. The
// attack it stands for: the process stopped between the send of its claim and
// the entry that says a node took it, and the node of chain I is down.
func TestAClaimNodeRShowsIsPressedWhileChainIIsSilent(t *testing.T) {
	b, raw := stoppedAtClaim(t)
	b.r.effects[raw]() // the claim reached the node, and the record does not say so
	b.r.stuck = true
	b.i.fail["tip"] = errScripted
	pass := func(state State) {
		t.Helper()
		if got, err := b.m.Step(context.Background(), b.id); !errors.Is(err, errScripted) || got != state {
			t.Fatalf("state %q, %v; want %q; the record holds %v", got, err, state, b.kinds())
		}
	}
	pass(StateClaimed)
	if seen := b.rec().last(LockR, EntrySecretSeen); seen == nil || seen.TxID != b.rec().last(LockR, EntryClaim).TxID {
		t.Fatalf("the record does not hold the claim node R shows as public: %v", b.kinds())
	}
	b.r.mine(1)
	pass(StateClaimed)
	if !slices.Equal(b.r.events, []string{"claim", "raise"}) {
		t.Fatalf("a claim that waits was not raised in the next block: %v", b.r.events)
	}
	b.r.stuck = false
	b.r.mine(b.r.depth)
	pass(ClosedComplete)
}

// A secret the record holds as public rests on nothing of chain I: the claim
// of lock R is sent again, raised and closed while the node of chain I gives no
// answer or holds no lock I. The attack it stands for: the party's claim left
// its node, the node of chain I is down, and lock R's height passes.
func TestAPublicSecretClaimsLockRWhateverChainIAnswers(t *testing.T) {
	for _, call := range []string{"tip", "find", "spend", "no lock"} {
		t.Run("chain I: "+call, func(t *testing.T) {
			b, lock := atClaim(t, soqForLitecoin)
			raw := b.rec().Claims[b.rec().last(LockR, EntryClaim).TxID]
			b.r.evict(lock)
			b.r.stuck = true
			want := errScripted
			if b.i.fail[call] = errScripted; call == "no lock" {
				b.i.fail, b.i.outs[LockI], want = map[string]error{}, nil, nil
			}
			pass := func(state State) {
				t.Helper()
				if got, err := b.m.Step(context.Background(), b.id); !errors.Is(err, want) || got != state {
					t.Fatalf("state %q, %v; want %q and %v", got, err, state, want)
				}
			}
			pass(StateClaiming)
			if !slices.Equal(b.r.sent, []string{raw}) || b.secrets() != 1 {
				t.Fatalf("chain R was sent %d recorded claims; the secret was handed to %d calls", len(b.r.sent), b.secrets())
			}
			pass(StateClaimed) // the node holds it again: nothing in the same block
			b.r.mine(1)
			pass(StateClaimed)
			if !slices.Equal(b.r.events, []string{"claim", "claim", "raise"}) {
				t.Fatalf("a claim that waits was not raised in the next block: %v", b.r.events)
			}
			b.r.stuck = false
			b.r.mine(b.r.depth - 1)
			pass(StateClaimed) // one block below its depth
			b.r.mine(1)
			pass(ClosedComplete)
			if k := b.kinds(); k[len(k)-1] != EntryClosed || len(b.i.events) != 1 {
				t.Fatalf("the record holds %v; chain I was sent %v", k, b.i.events)
			}
		})
	}
	t.Run("a signed claim no node took shows nothing", func(t *testing.T) {
		b, _ := stoppedAtClaim(t)
		b.r.tip = b.terms.Responder.LockHeight - 17 // one block past the margin
		b.i.fail["tip"] = errScripted
		if state, err := b.m.Step(context.Background(), b.id); !errors.Is(err, errScripted) || state != "" || len(b.r.sent)+len(b.r.events) != 0 {
			t.Fatalf("state %q, %v; chain R was sent %v", state, err, b.r.events)
		}
	})
	t.Run("a closed swap is not closed again", func(t *testing.T) {
		b, _ := atClaim(t, soqForLitecoin)
		b.r.mine(b.r.depth)
		b.want(ClosedComplete)
		entries := len(b.kinds())
		b.i.fail["tip"] = errScripted
		if state, err := b.m.Step(context.Background(), b.id); !errors.Is(err, errScripted) || state != ClosedComplete || len(b.kinds()) != entries {
			t.Fatalf("state %q, %v; the record holds %v", state, err, b.kinds())
		}
	})
	t.Run("another's spend of lock R in a block: nothing goes", func(t *testing.T) {
		b, lock := atClaim(t, soqForLitecoin)
		b.r.evict(lock)
		b.r.spends[outpoint(lock)] = Spent{TxID: txRefund, Height: b.r.tip, Block: blockHash(b.r.tip)}
		b.i.fail["tip"] = errScripted
		if state, err := b.m.Step(context.Background(), b.id); !errors.Is(err, errScripted) || state != StateClaiming || len(b.r.sent) != 0 {
			t.Fatalf("state %q, %v; chain R was sent %d recorded claims", state, err, len(b.r.sent))
		}
	})
}

// A public claim rests on node R's readings of that pass: with no tip or no
// spend read, nothing is sent and nothing is signed.
func TestAPublicClaimWaitsForNodeR(t *testing.T) {
	for _, call := range []string{"tip", "spend"} {
		for _, blind := range []bool{false, true} {
			b, lock := atClaim(t, soqForLitecoin)
			b.r.evict(lock)
			b.r.fail[call] = errScripted
			if blind {
				b.i.fail["tip"] = errScripted
			}
			if err := b.stepErr(); !errors.Is(err, errScripted) || len(b.r.sent) != 0 || b.secrets() != 1 {
				t.Fatalf("chain R gives no %s (chain I silent: %v): %v; %d recorded claims sent, the secret handed to %d calls", call, blind, err, len(b.r.sent), b.secrets())
			}
		}
	}
}

// Once a refund of lock I is signed, the secret is shown to no claim for the
// first time. The attack it stands for is the party's own, the other way round
// from row W3-1: its refund waits at other nodes, a reorganisation takes the
// tip of chain I below the lock height, the first show passes its checks
// again, and the party holds lock R and takes lock I back.
func TestNoFirstShowOnceARefundOfLockIIsSigned(t *testing.T) {
	b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	own := b.locked()
	b.i.tip = b.terms.Initiator.LockHeight
	b.want(StateRefunding)
	b.i.evict(own) // the party's node dropped the refund
	b.i.tip = b.terms.Initiator.LockHeight - 5
	b.lockR(b.offer.Wants.Amount, b.r.depth)
	for range 3 {
		b.want(StateLocked)
	}
	if b.secrets() != 0 || len(b.r.events) != 0 || len(b.kinds()) != 3 {
		t.Fatalf("with a signed refund of lock I, the secret was handed to %d calls and chain R was sent %v; the record holds %v", b.secrets(), b.r.events, b.kinds())
	}
}

// A swap is not closed lost on a pass that did not read chain R: lock R may
// stand there, to be claimed with the secret the responder showed.
func TestLostIsNotClosedWhileChainRIsNotRead(t *testing.T) {
	b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	own := b.locked()
	b.i.spends[outpoint(own)] = Spent{TxID: txClaim, Secret: b.rec().Secret}
	b.i.mine(b.i.depth)
	b.r.fail["tip"] = errScripted
	if state, err := b.m.Step(context.Background(), b.id); !errors.Is(err, errScripted) || state != StateClaiming || b.rec().Closed() {
		t.Fatalf("state %q, %v; the record holds %v", state, err, b.kinds())
	}
	b.r.fail["tip"] = nil
	b.want(ClosedLost)
}

// The output of lock R a record noted is the one claimed, whatever the chain
// holds first on a later pass.
func TestTheNotedOutputOfLockRIsTheOneClaimed(t *testing.T) {
	b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	b.locked()
	noted := b.lockR(b.offer.Wants.Amount, b.r.depth)
	b.r.fail["claim"] = errScripted
	if err := b.stepErr(); !errors.Is(err, errScripted) || b.rec().last(LockR, EntryClaimIntent) == nil {
		t.Fatalf("Step: %v with the record at %v", err, b.kinds())
	}
	b.r.fail["claim"] = nil
	earlier := noted
	earlier.TxID = txFunding
	b.r.outs[LockR] = []Found{earlier, noted}
	b.want(StateClaiming)
	if _, other := b.r.spends[outpoint(earlier)]; other || b.r.spends[outpoint(noted)].Secret == nil {
		t.Fatalf("the claim did not take the noted output: %v", b.r.spends)
	}
}

// A contract holds the party's private key of the other chain, and no verb
// prints it: a leg that puts a contract into an error writes no key.
func TestAContractPrintsNoKey(t *testing.T) {
	b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	b.take()
	r := b.rec()
	c := Contract{Terms: r.Terms, Lock: LockI, Key: r.Key}
	decimal := strings.Trim(fmt.Sprintf("%d", r.Key), "[]")
	for _, text := range []string{fmt.Sprintf("%v", c), fmt.Sprintf("%+v", &c), fmt.Sprintf("%x", c), fmt.Sprintf("%#v", c), fmt.Errorf("audit of %s", c).Error()} {
		if strings.Contains(text, decimal) || strings.Contains(text, hex.EncodeToString(r.Key)) || !strings.Contains(text, "lock 1") {
			t.Fatalf("the text of a contract: %q", text)
		}
	}
}

// A pass that cannot read chain I notes as public only a spend of lock R that
// shows the swap's secret, and notes it once. The attack the first case stands
// for: a claim signed and never sent, lock R's height passed, the responder's
// refund of lock R at the node; noted as public, the claim would show the
// secret with no margin while that refund can confirm.
func TestAPassWithoutChainINotesOnlyTheSwapsSecret(t *testing.T) {
	notedLock := func(b *bench) Found {
		e := b.rec().last(LockR, EntryLockSeen)
		return Found{TxID: e.TxID, Index: e.Index}
	}
	for _, inBlock := range []bool{false, true} {
		b, _ := stoppedAtClaim(t)
		b.r.tip = b.terms.Responder.LockHeight + 1
		refund := Spent{TxID: txRefund}
		if inBlock {
			refund.Height, refund.Block = b.r.tip, blockHash(b.r.tip)
		}
		b.r.spends[outpoint(notedLock(b))] = refund
		b.i.fail["tip"] = errScripted
		for range 2 {
			if state, err := b.m.Step(context.Background(), b.id); !errors.Is(err, errScripted) || state != "" {
				t.Fatalf("a refund of lock R, in a block %v: state %q, %v", inBlock, state, err)
			}
		}
		if b.rec().public() || len(b.r.sent)+len(b.r.events) != 0 {
			t.Fatalf("a refund of lock R, in a block %v: the record holds %v; chain R was sent %v", inBlock, b.kinds(), b.r.events)
		}
	}
	t.Run("a spend with another secret", func(t *testing.T) {
		b, _ := stoppedAtClaim(t)
		other := [32]byte{1}
		b.r.spends[outpoint(notedLock(b))] = Spent{TxID: txClaim, Secret: &other, Height: b.r.tip, Block: blockHash(b.r.tip)}
		b.r.mine(b.r.depth)
		b.i.fail["tip"] = errScripted
		if err := b.stepErr(); !errors.Is(err, ErrLeg) || b.rec().public() || b.rec().Closed() {
			t.Fatalf("Step: %v; the record holds %v", err, b.kinds())
		}
	})
	t.Run("the party's claim, read on four passes", func(t *testing.T) {
		b, raw := stoppedAtClaim(t)
		b.r.effects[raw]()
		b.r.stuck = true
		b.i.fail["tip"] = errScripted
		for range 4 {
			if state, err := b.m.Step(context.Background(), b.id); !errors.Is(err, errScripted) || state != StateClaimed {
				t.Fatalf("state %q, %v", state, err)
			}
		}
		if k := b.kinds(); len(k) != 6 || k[5] != EntrySecretSeen {
			t.Fatalf("the claim node R shows is noted once: %v", k)
		}
	})
}

// A swap closed lost with a second output of lock I on the chain: the
// responder claimed one and took lock R back. The other is the party's from
// the lock height on, with no period to wait, and the swap stays closed lost.
func TestTheSecondOutputOfLockIIsTakenBackAfterALostSwap(t *testing.T) {
	b, lock := atClaim(t, soqForLitecoin)
	own := b.i.outs[LockI][0]
	second := own
	second.TxID = txFunding
	b.i.outs[LockI] = append(b.i.outs[LockI], second)
	b.r.tip = b.terms.Responder.LockHeight + 1
	b.r.spends[outpoint(lock)] = Spent{TxID: txRefund, Height: b.r.tip, Block: blockHash(b.r.tip)}
	b.r.mine(b.r.depth)
	b.i.spends[outpoint(own)] = Spent{TxID: txClaim, Secret: b.rec().Secret}
	b.i.mine(b.i.depth)
	b.want(ClosedLost)
	b.i.tip = b.terms.Initiator.LockHeight - 1
	b.want(ClosedLost)
	if len(b.i.events) != 1 {
		t.Fatalf("a refund went before the lock height: %v", b.i.events)
	}
	b.i.tip++
	for range 2 { // once a block
		b.want(ClosedLost)
	}
	if !slices.Equal(b.i.events, []string{"fund", "refund"}) || b.i.spends[outpoint(second)].TxID == "" {
		t.Fatalf("chain I was sent %v, want one refund of the output the responder left", b.i.events)
	}
	b.i.mine(b.i.depth)
	b.want(ClosedLost)
	if k := b.kinds(); k[len(k)-1] != EntryRefund || len(b.i.events) != 2 || len(b.r.events) != 1 {
		t.Fatalf("the record holds %v; chain I was sent %v, chain R %v", k, b.i.events, b.r.events)
	}
}

// A swap closed lost whose node holds one output of lock I, or none, takes no
// step while the responder's claim holds that output: a funding sent again
// would pay the responder a second time. Once that claim has left the chain
// the output stands again, and the party's key takes it back.
func TestALostSwapWithNoSecondOutputTakesNoStep(t *testing.T) {
	for _, none := range []bool{false, true} {
		b, lock := atClaim(t, soqForLitecoin)
		own := b.i.outs[LockI][0]
		b.r.tip = b.terms.Responder.LockHeight + 1
		b.r.spends[outpoint(lock)] = Spent{TxID: txRefund, Height: b.r.tip, Block: blockHash(b.r.tip)}
		b.r.mine(b.r.depth)
		b.i.spends[outpoint(own)] = Spent{TxID: txClaim, Secret: b.rec().Secret}
		b.i.mine(b.i.depth)
		b.want(ClosedLost)
		before := len(b.kinds())
		if none {
			b.i.outs[LockI] = nil
		}
		b.i.tip = b.terms.Initiator.LockHeight + 1
		b.want(ClosedLost)
		if len(b.i.events) != 1 || len(b.i.sent) != 0 || len(b.kinds()) != before {
			t.Fatalf("chain I was sent %v and %d recorded transactions; the record holds %v", b.i.events, len(b.i.sent), b.kinds())
		}
		if none {
			continue
		}
		delete(b.i.spends, outpoint(own)) // the claim left the chain
		b.want(ClosedLost)
		if !slices.Equal(b.i.events, []string{"fund", "refund"}) || b.i.spends[outpoint(own)].TxID == "" {
			t.Fatalf("chain I was sent %v, want a refund of the output that stands again", b.i.events)
		}
	}
}

// The record holds the secret as public and no intent to claim, with the note
// of lock R or without it: the process stopped between two writes. A pass
// that cannot read chain I notes the lock where the record holds none, writes
// the intent and claims. The attack it stands for: the responder claimed lock
// I with the secret, the node of chain I is down, and lock R's height passes
// with lock R unclaimed.
func TestAPublicSecretWithNoIntentClaimsLockRWithoutChainI(t *testing.T) {
	for _, note := range []bool{true, false} {
		b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.locked()
		lock := b.lockR(b.offer.Wants.Amount, b.r.depth)
		add := []Entry{{Kind: EntrySecretSeen, Lock: LockI, TxID: txClaim}}
		if note {
			add = append(add, Entry{Kind: EntryLockSeen, Lock: LockR, TxID: lock.TxID, Index: lock.Index, Value: lock.Value, Height: lock.Height, Block: lock.Block, Raw: lock.Raw})
		}
		if err := b.m.add(b.rec(), "", add...); err != nil {
			t.Fatal(err)
		}
		b.restart()
		b.i.fail["tip"] = errScripted
		state, err := b.m.Step(context.Background(), b.id)
		if !errors.Is(err, errScripted) {
			t.Fatalf("Step: %v", err)
		}
		r := b.rec()
		seen, intent := r.last(LockR, EntryLockSeen), r.last(LockR, EntryClaimIntent)
		if state != StateClaiming || seen == nil || seen.TxID != lock.TxID || intent == nil || intent.TxID != lock.TxID ||
			r.last(LockR, EntryClaim) == nil || !slices.Equal(b.r.events, []string{"claim-public"}) {
			t.Fatalf("lock R noted before the pass: %v; state %q; the record holds %v; chain R was sent %v", note, state, b.kinds(), b.r.events)
		}
	}
}

// A swap closed complete whose node holds no output of lock I any more stays
// closed: it is not reported as funding, and its funding is not sent again.
func TestACompletedSwapWhoseLockILeftTheChainFundsNothing(t *testing.T) {
	b, _ := atClaim(t, soqForLitecoin)
	b.r.mine(b.r.depth)
	b.want(ClosedComplete)
	before := len(b.kinds())
	b.i.outs[LockI] = nil
	for range 2 {
		b.want(ClosedComplete)
	}
	if len(b.i.events) != 1 || len(b.i.sent) != 0 || len(b.kinds()) != before {
		t.Fatalf("chain I was sent %v and %d recorded transactions; the record holds %v", b.i.events, len(b.i.sent), b.kinds())
	}
}

// A swap closed clean answers from its record: nothing was funded, and no
// node is read.
func TestASwapClosedCleanReadsNoNode(t *testing.T) {
	b := newBench(t, lockpair.Soqucoin, lockpair.Litecoin)
	b.take()
	if err := b.m.Withdraw(b.id); err != nil {
		t.Fatal(err)
	}
	b.i.fail["tip"], b.r.fail["tip"] = errScripted, errScripted
	if got, err := b.m.Step(context.Background(), b.id); err != nil || got != ClosedClean {
		t.Fatalf("state %q, %v; want %q from the record alone", got, err, ClosedClean)
	}
}

// A record put back to before its funding holds no outpoint to ask for. A
// funding that waits holds a second one back, and so does the block that
// takes it between the search of the blocks and the leg's read of what waits:
// the leg is handed the tip the lock was searched for at, and funds only
// while its node still stands there. The next pass finds the lock.
func TestAFundingOfLockIMinedAfterTheSearchIsNotSignedAgain(t *testing.T) {
	for _, chains := range [][2]lockpair.Chain{soqForLitecoin, {lockpair.Litecoin, lockpair.Soqucoin}} {
		t.Run(fmt.Sprintf("%s for %s", chains[0], chains[1]), func(t *testing.T) {
			b := newBench(t, chains[0], chains[1])
			b.take()
			b.i.pool = append(b.i.pool, pending{LockI, Found{TxID: txFunding, Index: 1, Value: b.offer.Gives.Amount, Raw: rawPublic}})
			if err := b.stepErr(); !errors.Is(err, ErrFundingWaits) || b.i.calls["signed:fund"] != 0 {
				t.Fatalf("with the first funding at the node: %v; %d fundings signed", err, b.i.calls["signed:fund"])
			}
			b.m.I.Leg = late{b.i, b.i}
			if err := b.stepErr(); !errors.Is(err, errTipMoved) || !errors.Is(err, ErrUnsent) || b.i.calls["signed:fund"] != 0 {
				t.Fatalf("with the first funding mined after the search: %v; %d fundings signed", err, b.i.calls["signed:fund"])
			}
			b.m.I.Leg = b.i
			b.want(StateAttention) // a lock of the script, and no funding in the record
			if b.i.calls["signed:fund"] != 0 || len(b.i.outs[LockI]) != 1 || len(b.i.pool) != 0 {
				t.Fatalf("%d fundings signed; %d outputs of lock I in blocks", b.i.calls["signed:fund"], len(b.i.outs[LockI]))
			}
		})
	}
}
