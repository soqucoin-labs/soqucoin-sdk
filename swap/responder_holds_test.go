// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
)

// atTheClaim brings a swap to the responder's claim of lock I, which waits: the
// initiator's claim of lock R showed the secret from the mempool.
func atTheClaim(t *testing.T, chains [2]lockpair.Chain) (b *rbench, lockI, lockR Found) {
	t.Helper()
	b = newResponder(t, chains[0], chains[1])
	lockI, lockR = b.locked()
	b.spend(b.r, lockR, txClaim, 0, true)
	b.want(StateClaiming)
	return b, lockI, lockR
}

// The secret rests on nothing of chain R once the record holds it: the claim
// of lock I goes before node R is asked, whatever it would answer, and a pass
// that read the secret while node I gave no answer claims on the next that does.
func TestTheResponderClaimsLockIWhateverNodeRAnswers(t *testing.T) {
	ctx := context.Background()
	for _, silent := range []string{"tip", "find", "spend"} {
		b, lockI, _ := atTheClaim(t, soqForLitecoin)
		b.i.evict(lockI) // the node dropped the claim
		b.r.fail[silent] = errScripted
		if state, err := b.m.Step(ctx, b.id); state != StateClaiming || err != nil || b.i.spends[outpoint(lockI)].Secret == nil {
			t.Fatalf("node R silent on %s: state %q, %v; the recorded claim did not go again", silent, state, err)
		}
		if len(b.i.sent) != 1 || b.i.calls["secret"] != 1 {
			t.Fatalf("node R silent on %s: %d sends and %d claims signed", silent, len(b.i.sent), b.i.calls["secret"])
		}
	}

	t.Run("without the secret a silent node R ends the pass", func(t *testing.T) {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.locked()
		b.r.tip, b.r.fail["spend"] = b.terms.Responder.LockHeight, errScripted
		if state, err := b.m.Step(ctx, b.id); state != "" || !errors.Is(err, errScripted) || len(b.r.events) != 1 {
			t.Fatalf("state %q, %v; chain R was sent %v", state, err, b.r.events)
		}
	})

	t.Run("the secret is read while node I gives no answer", func(t *testing.T) {
		for _, silent := range []string{"tip", "find", "spend"} {
			b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
			lockI, lockR := b.locked()
			b.spend(b.r, lockR, txClaim, 0, true)
			b.i.fail[silent] = errScripted
			if state, err := b.m.Step(ctx, b.id); state != StateClaiming || !errors.Is(err, errScripted) || b.rec().Secret == nil || b.i.calls["secret"] != 0 {
				t.Fatalf("node I silent on %s: state %q, %v", silent, state, err)
			}
			// The claim of lock R leaves its node and lock R passes its height. No refund
			// goes while chain I is not read: the party's claim may confirm there.
			b.r.evict(lockR)
			b.r.tip = b.terms.Responder.LockHeight
			if state, err := b.m.Step(ctx, b.id); state != StateClaiming || !errors.Is(err, errScripted) || len(b.r.events) != 1 {
				t.Fatalf("node I silent on %s: state %q, %v; chain R was sent %v", silent, state, err, b.r.events)
			}
			b.i.fail = map[string]error{}
			b.want(StateClaiming)
			if b.i.spends[outpoint(lockI)].Secret == nil || len(b.r.events) != 1 {
				t.Fatalf("node I answers again: lock I is not claimed, or chain R was sent %v", b.r.events)
			}
		}
	})

	t.Run("with nothing of lock I to claim and no claim signed, lock R is taken back", func(t *testing.T) {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		_, lockR := b.locked()
		b.spend(b.r, lockR, txClaim, 0, true)
		b.i.outs[LockI] = nil // a reorganisation past the depth took lock I
		b.want(StateClaiming)
		b.r.evict(lockR)
		b.r.tip = b.terms.Responder.LockHeight
		b.want(StateRefunding)
		if !slices.Equal(b.r.events, []string{"fund", "refund"}) || b.i.calls["secret"] != 0 {
			t.Fatalf("chain R was sent %v", b.r.events)
		}
	})
}

// A claim the node refuses as recorded is signed again at most once a block
// of chain I, so a node that takes nothing does not fill the record.
func TestTheRespondersClaimIsSignedAgainOnceABlock(t *testing.T) {
	b, lockI, _ := atTheClaim(t, [2]lockpair.Chain{lockpair.Soqucoin, lockpair.Bitcoin})
	b.i.evict(lockI)
	b.i.fail["send"] = errScripted
	for range 3 {
		if err := b.stepErr(); !errors.Is(err, errScripted) {
			t.Fatalf("Step: %v, want the node's refusal", err)
		}
	}
	if b.i.calls["signed:claim-public"] != 1 {
		t.Fatalf("%d claims signed in one block", b.i.calls["signed:claim-public"])
	}
	b.i.mine(1)
	b.want(StateClaiming)
	b.i.evict(lockI)
	for range 3 {
		_ = b.stepErr()
	}
	if got := b.kinds(); b.i.calls["signed:claim-public"] != 2 || got[len(got)-1] != EntryClaim || len(b.rec().Claims) != 2 {
		t.Fatalf("%d claims signed after one more block; the record holds %v", b.i.calls["signed:claim-public"], got)
	}
}

// A claim that waits is raised once a block of chain I: a child elsewhere, and
// on Bitcoin a claim signed again, which the record seals.
func TestTheRespondersClaimIsRaisedOnceABlock(t *testing.T) {
	for chain, kind := range map[lockpair.Chain]string{lockpair.Litecoin: EntryRaise, lockpair.Bitcoin: EntryClaim} {
		b, _, _ := atTheClaim(t, [2]lockpair.Chain{chain, lockpair.Soqucoin})
		b.i.stuck = true
		b.want(StateClaimed)
		if len(b.i.raised) != 0 {
			t.Fatalf("%s: a raise in the block the claim was signed at", chain)
		}
		b.i.mine(1)
		b.want(StateClaimed)
		b.want(StateClaimed)
		r := b.rec()
		last := r.Entries[len(r.Entries)-1]
		if len(b.i.raised) != 1 || last.Kind != kind || last.Lock != LockI || (kind == EntryClaim) != (r.Claims[last.TxID] != "") || (kind == EntryRaise) != (last.Raw != "") {
			t.Fatalf("%s: %d raises; the last entry is %+v", chain, len(b.i.raised), last)
		}
		// A raise recorded and never sent goes before the next names it.
		b.i.mine(1)
		delete(b.i.held, last.TxID)
		b.want(StateClaimed)
		if len(b.i.raised) != 2 || b.i.raised[1] != last.TxID || !b.i.held[last.TxID] {
			t.Fatalf("%s: the raises named %v, want %s sent first", chain, b.i.raised, last.TxID)
		}
		b.i.stuck = false
		b.i.mine(1)
		b.want(StateClaimed) // in a block: nothing is raised
		if len(b.i.raised) != 2 {
			t.Fatalf("%s: a claim in a block was raised", chain)
		}
	}
}

// A leg that reports other bytes as the secret of a spend teaches nothing:
// the pass ends, the record holds no secret and nothing is sent or closed.
func TestASpendWithAnotherSecretTeachesTheResponderNothing(t *testing.T) {
	other := [32]byte{1}
	b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
	lockI, lockR := b.locked()
	b.r.spends[outpoint(lockR)] = Spent{TxID: txClaim, Secret: &other}
	if err := b.stepErr(); !errors.Is(err, ErrLeg) || b.rec().Secret != nil || len(b.i.events) != 0 {
		t.Fatalf("Step: %v, want ErrLeg and no secret; chain I was sent %v", err, b.i.events)
	}
	b.spend(b.r, lockR, txClaim, 0, true)
	b.i.spends[outpoint(lockI)] = Spent{TxID: txRefund, Secret: &other, Height: b.i.tip - b.i.depth, Block: block}
	if err := b.stepErr(); !errors.Is(err, ErrLeg) || b.rec().Closed() || len(b.i.events) != 0 {
		t.Fatalf("Step: %v, want ErrLeg; the record holds %v", err, b.kinds())
	}
}

// A record put back as it stood before the secret was read: the party's claim
// of lock I shows the secret again, and no refund of lock R follows it.
func TestARespondersRecordPutBackReadsTheSecretFromLockI(t *testing.T) {
	b, lockI, lockR := atTheClaim(t, soqForLitecoin)
	b.cut(3)
	b.r.evict(lockR)
	b.r.tip = b.terms.Responder.LockHeight + 1
	b.want(StateClaimed)
	r := b.rec()
	if seen := r.Entries[len(r.Entries)-1]; r.Secret == nil || seen.Kind != EntrySecretSeen || seen.Lock != LockI || seen.TxID != b.i.spends[outpoint(lockI)].TxID {
		t.Fatalf("the record holds %v, want the secret seen on lock I", b.kinds())
	}
	b.i.mine(b.i.depth)
	b.want(ClosedComplete)
	if len(b.r.events) != 1 || b.r.calls["signed:refund"] != 0 {
		t.Fatalf("chain R was sent %v", b.r.events)
	}

	t.Run("both locks show the secret on one pass", func(t *testing.T) {
		b, _, _ := atTheClaim(t, soqForLitecoin)
		b.cut(3)
		b.r.tip = b.terms.Responder.LockHeight + 1
		b.want(StateClaimed)
		r := b.rec()
		if seen := r.Entries[len(r.Entries)-1]; r.Secret == nil || seen.Kind != EntrySecretSeen || seen.Lock != LockR || seen.TxID != txClaim {
			t.Fatalf("the record holds %v, want the secret seen on lock R, which is read first", b.kinds())
		}
		// The claim that waits is the party's own: none is signed beside it, and no refund.
		if b.i.calls["secret"] != 1 || len(b.i.sent) != 0 || len(b.r.events) != 1 {
			t.Fatalf("the secret went to %d calls; chain I was sent %d recorded transactions and chain R %v", b.i.calls["secret"], len(b.i.sent), b.r.events)
		}
	})
}

// A node that lost its mempool gets the claim and its raises again before the
// next raise. On Litecoin each raise spends the one before it, so all go, in
// order. On Soqucoin each raise spends the claim and takes the place of the
// raise before, so the newest alone follows the claim: a node that holds it
// refuses an earlier one.
func TestTheRespondersRaisesGoAgainInOrder(t *testing.T) {
	for chain, holds := range map[lockpair.Chain]int{lockpair.Litecoin: 5, lockpair.Soqucoin: 2} {
		t.Run(string(chain), func(t *testing.T) {
			other := map[lockpair.Chain]lockpair.Chain{lockpair.Litecoin: lockpair.Soqucoin, lockpair.Soqucoin: lockpair.Litecoin}[chain]
			b, lockI, _ := atTheClaim(t, [2]lockpair.Chain{chain, other})
			b.i.stuck = true
			b.want(StateClaimed)
			for range 3 {
				b.i.mine(1)
				b.want(StateClaimed)
			}
			if len(b.i.raised) != 3 {
				t.Fatalf("%d raises in three blocks", len(b.i.raised))
			}
			b.i.evict(lockI) // the node lost the claim and its raises
			clear(b.i.held)
			b.want(StateClaiming) // the recorded claim goes again
			b.i.mine(1)
			b.want(StateClaimed)
			r := b.rec()
			if len(b.i.raised) != 4 || b.i.raised[3] != r.Entries[len(r.Entries)-2].TxID || len(b.i.held) != holds {
				t.Fatalf("the raises named %v, and the node holds %d transactions of %d", b.i.raised, len(b.i.held), holds)
			}
		})
	}
}

// The claim a node holds is the one raised. A second claim was signed after a
// send whose answer was lost, and the node took the first: the second's bytes
// stay where they are, and the raise names the first.
func TestTheClaimTheNodeHoldsIsTheOneRaised(t *testing.T) {
	b, lockI, _ := atTheClaim(t, [2]lockpair.Chain{lockpair.Litecoin, lockpair.Soqucoin})
	b.i.stuck = true
	first := b.rec().Entries[len(b.rec().Entries)-1]
	b.i.evict(lockI)
	b.i.mine(1)
	b.i.fail["send"], b.i.lost["claim-public"] = errScripted, "bytes"
	if err := b.stepErr(); err == nil {
		t.Fatal("a claim whose bytes reached no node answered no error")
	}
	r := b.rec()
	second := r.Entries[len(r.Entries)-1]
	if second.Kind != EntryClaim || second.TxID == first.TxID {
		t.Fatalf("the record holds %v, want a second claim", b.kinds())
	}
	b.i.fail, b.i.lost = map[string]error{}, map[string]string{}
	b.i.effects[r.Claims[first.TxID]]() // the first claim reached the node after all
	b.i.mine(1)
	b.want(StateClaimed)
	if len(b.i.raised) != 1 || b.i.raised[0] != first.TxID || slices.Contains(b.i.sent, r.Claims[second.TxID]) {
		t.Fatalf("the raise named %v, want the claim the node holds", b.i.raised)
	}
}

// stalled is a leg that answers its tip only when the time of the pass is
// over, and timely one that answers no tip once it is.
type stalled struct{ Leg }

func (stalled) Tip(ctx context.Context, _ Side) (Tip, error) {
	<-ctx.Done()
	return Tip{}, ctx.Err()
}

type timely struct{ Leg }

func (l timely) Tip(ctx context.Context, of Side) (Tip, error) {
	if err := ctx.Err(); err != nil {
		return Tip{}, err
	}
	return l.Leg.Tip(ctx, of)
}

// A record that holds the secret takes lock I before it asks node R anything:
// a node R that answers nothing until the time of the pass is over holds no
// claim back.
func TestANodeRThatAnswersNothingHoldsNoClaimBack(t *testing.T) {
	b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
	lockI, lockR := b.locked()
	b.spend(b.r, lockR, txClaim, 0, true)
	b.i.fail["tip"] = errScripted // the pass reads the secret and cannot claim
	if err := b.stepErr(); err == nil || b.rec().Secret == nil {
		t.Fatalf("Step: %v; the record holds no secret", err)
	}
	b.i.fail = map[string]error{}
	b.m.R.Leg, b.m.I.Leg = stalled{b.m.R.Leg}, timely{b.m.I.Leg}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if state, err := b.m.Step(ctx, b.id); err != nil || state != StateClaiming || b.i.spends[outpoint(lockI)].Secret == nil {
		t.Fatalf("state %q, %v; lock I is not claimed", state, err)
	}
}

// Two passes over one swap that overlap: the second runs whole at the moment
// the first is about to sign. The store refuses the first's note, and one
// transaction of the kind reaches a node. Two programs inside one replacement
// of the file are not held by this: the store's comment names them.
func TestTwoPassesThatOverlapSendOneOfEach(t *testing.T) {
	for what, at := range map[string]func(b *rbench) *scripted{
		"fund": func(b *rbench) *scripted { b.accept(); b.lockI(b.terms.Initiator.Amount, 30); return b.r },
		"claim-public": func(b *rbench) *scripted {
			_, lockR := b.locked()
			b.spend(b.r, lockR, txClaim, 0, true)
			return b.i
		},
		"refund": func(b *rbench) *scripted { b.locked(); b.r.tip = b.terms.Responder.LockHeight; return b.r },
	} {
		t.Run(what, func(t *testing.T) {
			b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
			l := at(b)
			first, sent, second := b.m, len(l.events), false
			l.before = func(method string) {
				if method == what && !second {
					second = true
					b.restart()
					b.step()
				}
			}
			if _, err := first.Step(context.Background(), b.id); !errors.Is(err, ErrMoved) {
				t.Fatalf("the pass that was passed: %v, want ErrMoved", err)
			}
			if got := l.events[sent:]; l.calls["signed:"+what] != 2 || !slices.Equal(got, []string{what}) {
				t.Fatalf("%d were signed and the node was sent %v, want two signed and one sent", l.calls["signed:"+what], got)
			}
		})
	}
}

// blind is a leg whose search finds no output of a lock.
type blind struct{ Leg }

func (blind) Find(context.Context, Contract, int64) ([]Found, error) { return nil, ErrNoLock }

// A leg that answers ErrNoLock for a lock that stands costs time and no coin:
// no second funding is signed, no refund goes beside the initiator's claim,
// and the next pass that finds the lock takes the swap up where it stood.
func TestALegThatFindsNoLockThatStands(t *testing.T) {
	t.Run("lock R", func(t *testing.T) {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		lockI, lockR := b.locked()
		seeing := b.m.R.Leg
		b.m.R.Leg = blind{seeing}
		b.spend(b.r, lockR, txClaim, 0, true) // the initiator's claim, which the pass does not read
		b.r.tip = b.terms.Responder.LockHeight
		for range 3 {
			b.want(StateFunding)
			b.r.mine(1)
		}
		if b.r.calls["signed:fund"] != 1 || !slices.Equal(b.r.events, []string{"fund"}) || b.rec().Secret != nil {
			t.Fatalf("%d fundings signed, chain R was sent %v", b.r.calls["signed:fund"], b.r.events)
		}
		b.m.R.Leg = seeing
		b.want(StateClaiming)
		if b.i.spends[outpoint(lockI)].Secret == nil {
			t.Fatal("lock I is not claimed on the pass that finds lock R again")
		}
	})

	t.Run("lock I", func(t *testing.T) {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		lockI, lockR := b.locked()
		seeing := b.m.I.Leg
		b.m.I.Leg = blind{seeing}
		b.spend(b.r, lockR, txClaim, 0, true)
		b.r.tip = b.terms.Responder.LockHeight
		for range 3 {
			b.want(StateClaiming)
		}
		if b.i.calls["secret"] != 0 || !slices.Equal(b.r.events, []string{"fund"}) {
			t.Fatalf("the secret went to %d calls, chain R was sent %v", b.i.calls["secret"], b.r.events)
		}
		b.m.I.Leg = seeing
		b.want(StateClaiming)
		if b.i.spends[outpoint(lockI)].Secret == nil || len(b.r.events) != 1 {
			t.Fatalf("lock I is not claimed, or chain R was sent %v", b.r.events)
		}
	})
}

// empty is a leg whose search answers no output and no error, which the
// contract of Leg does not allow.
type empty struct{ Leg }

func (empty) Find(context.Context, Contract, int64) ([]Found, error) { return nil, nil }

// A search of chain I that answers no output and no error is read as no lock:
// the pass funds nothing and claims nothing, and the next pass that finds lock
// I goes on.
func TestASearchThatAnswersNoOutputIsNoLock(t *testing.T) {
	t.Run("before the funding", func(t *testing.T) {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		b.accept()
		b.lockI(b.terms.Initiator.Amount, 30)
		seeing := b.m.I.Leg
		b.m.I.Leg = empty{seeing}
		b.want(StateWatching)
		if b.fundings() != 0 || len(b.kinds()) != 0 {
			t.Fatalf("%d fundings, and the record holds %v", b.fundings(), b.kinds())
		}
		b.m.I.Leg = seeing
		b.want(StateFunding)
	})

	t.Run("with the secret", func(t *testing.T) {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		lockI, lockR := b.locked()
		seeing := b.m.I.Leg
		b.m.I.Leg = empty{seeing}
		b.spend(b.r, lockR, txClaim, 0, true)
		b.want(StateClaiming)
		if b.i.calls["secret"] != 0 || len(b.i.events) != 0 {
			t.Fatalf("the secret went to %d calls, chain I was sent %v", b.i.calls["secret"], b.i.events)
		}
		b.m.I.Leg = seeing
		b.want(StateClaiming)
		if b.i.spends[outpoint(lockI)].Secret == nil {
			t.Fatal("lock I is not claimed on the pass that finds it again")
		}
	})
}

// An output of lock R that the record holds no funding of is the operator's,
// and so is a funding that left the chain after its refund was signed.
func TestALockRTheRecordDidNotFundIsLeftToTheOperator(t *testing.T) {
	b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
	b.accept()
	b.lockI(b.terms.Initiator.Amount, 30)
	b.r.outs[LockR] = []Found{{TxID: txLockR, Index: 1, Value: b.terms.Responder.Amount, Height: b.r.tip, Block: blockHash(b.r.tip), Raw: rawPublic}}
	b.want(StateAttention)
	b.r.tip = b.terms.Responder.LockHeight
	b.want(StateAttention)
	if len(b.kinds()) != 0 || b.fundings() != 0 || len(b.r.events) != 0 {
		t.Fatalf("the record holds %v; chain R was sent %v", b.kinds(), b.r.events)
	}

	b = newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
	b.locked()
	b.r.tip = b.terms.Responder.LockHeight
	b.want(StateRefunding)
	b.r.outs[LockR], b.r.spends, b.r.tip = nil, map[string]Spent{}, b.r.tip-60 // a long reorganisation
	b.want(StateAttention)
	if b.fundings() != 1 || len(b.r.sent) != 0 {
		t.Fatalf("a funding went again after its refund was signed: %v", b.r.sent)
	}
}

// Every output of lock R is the party's to take back, each in turn, and the
// swap closes refunded once a refund took the last at its depth.
func TestASecondOutputOfLockRIsTakenBackToo(t *testing.T) {
	b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
	_, lockR := b.locked()
	second := Found{TxID: txLockR, Index: 0, Value: lockR.Value, Height: b.r.tip, Block: blockHash(b.r.tip), Raw: rawPublic}
	b.r.outs[LockR] = append(b.r.outs[LockR], second)
	b.r.tip = b.terms.Responder.LockHeight
	b.want(StateRefunding)
	b.r.mine(b.r.depth)
	b.want(StateRefunding) // the first is back at its depth: the second goes
	if _, spent := b.r.spends[outpoint(second)]; !spent || b.rec().Closed() || len(b.r.misused) != 0 {
		t.Fatalf("the second output was not taken back: chain R was sent %v %v", b.r.events, b.r.misused)
	}
	b.r.mine(b.r.depth)
	b.want(ClosedRefunded)
	if !slices.Equal(b.r.events, []string{"fund", "refund", "refund"}) {
		t.Fatalf("chain R was sent %v", b.r.events)
	}

	t.Run("the secret shown on the second output is the swap's", func(t *testing.T) {
		b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
		lockI, lockR := b.locked()
		second := Found{TxID: txLockR, Index: 0, Value: lockR.Value, Height: b.r.tip, Block: blockHash(b.r.tip), Raw: rawPublic}
		b.r.outs[LockR] = append(b.r.outs[LockR], second)
		b.spend(b.r, second, txClaim, 0, true)
		b.want(StateClaiming)
		if b.i.spends[outpoint(lockI)].Secret == nil {
			t.Fatal("lock I is not claimed")
		}
	})
}

// A write the store does not take ends the pass before the step it was for,
// and a swap is not reported closed before its closing entry is on disk.
func TestAWriteTheStoreRefusesStopsTheRespondersStep(t *testing.T) {
	for name, at := range map[string]func(b *rbench){
		"the note of lock I": func(b *rbench) { b.accept(); b.lockI(b.terms.Initiator.Amount, 30) },
		"the secret":         func(b *rbench) { _, lockR := b.locked(); b.spend(b.r, lockR, txClaim, 0, true) },
		"the refund":         func(b *rbench) { b.locked(); b.r.tip = b.terms.Responder.LockHeight },
		"the entry that closes": func(b *rbench) {
			_, lockR := b.locked()
			b.spend(b.r, lockR, txRefund, b.r.tip-b.r.depth, false)
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
			at(b)
			before, sentI, sentR := b.kinds(), len(b.i.events), len(b.r.events)
			readOnly(t, b.dir)
			state, err := b.m.Step(context.Background(), b.id)
			if err == nil || strings.HasPrefix(string(state), "closed-") || len(b.i.events) != sentI || len(b.r.events) != sentR || b.i.calls["secret"] != 0 {
				t.Fatalf("state %q, %v; chain I was sent %v and chain R %v", state, err, b.i.events, b.r.events)
			}
			if got := b.kinds(); !slices.Equal(got, before) {
				t.Fatalf("the record holds %v, want %v", got, before)
			}
		})
	}
}

// The party's own depth on chain I can be above the one its leg audits at:
// the coin is sent only once lock I has the party's.
func TestADepthAboveTheLegsOwnHoldsTheFunding(t *testing.T) {
	b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
	b.m.I.Depth = 40
	b.accept()
	b.lockI(b.terms.Initiator.Amount, 39)
	b.want(StateWatching)
	if b.i.calls["audit"] != 0 || b.fundings() != 0 {
		t.Fatalf("at 39 confirmations of 40 the leg was asked %d audits and %d fundings went", b.i.calls["audit"], b.fundings())
	}
	b.i.mine(1)
	b.want(StateFunding)
	if b.fundings() != 1 || b.r.pairs[0].Depth != 40 {
		t.Fatalf("%d fundings; the leg was handed %+v", b.fundings(), b.r.pairs)
	}
}

// With the secret read and every output of lock R spent at the depth, the
// swap is not refunded: it waits for lock I.
func TestASwapWhoseLockRIsClaimedIsNotClosedRefunded(t *testing.T) {
	b := newResponder(t, lockpair.Soqucoin, lockpair.Litecoin)
	_, lockR := b.locked()
	b.i.outs[LockI] = nil // a reorganisation past the depth took lock I
	b.spend(b.r, lockR, txClaim, b.r.tip-b.r.depth, true)
	for range 3 {
		b.want(StateClaiming)
	}
	if b.rec().Closed() || len(b.r.events) != 1 || b.i.calls["secret"] != 0 {
		t.Fatalf("the record holds %v; chain R was sent %v", b.kinds(), b.r.events)
	}
}

// lax is a leg whose audit passes every output.
type lax struct{ Leg }

func (lax) Audit(context.Context, Contract, Found, int64) error { return nil }

// With the secret in the record no funding goes again, whatever the leg's
// audit answers: the initiator holds the secret, and a lock R that stood again
// would be its to take.
func TestNoFundingGoesAgainOnceTheSecretIsRead(t *testing.T) {
	b, lockI, _ := atTheClaim(t, soqForLitecoin)
	// A reorganisation: lock R and its claim are gone, and a block holds the
	// initiator's refund of lock I in the place of the party's claim.
	b.r.outs[LockR], b.r.spends = nil, map[string]Spent{}
	b.spend(b.i, lockI, txRefund, b.i.tip, false)
	b.m.I.Leg = lax{b.m.I.Leg}
	for range 3 {
		b.want(StateAttention)
	}
	if len(b.r.sent) != 0 || b.fundings() != 1 {
		t.Fatalf("the recorded funding went again with the secret public: %d sends", len(b.r.sent))
	}
}

// The responder's side of the same: a funding of lock R that the record does
// not hold, mined between the search of the blocks and the leg's read of what
// waits, is not signed a second time.
func TestAFundingOfLockRMinedAfterTheSearchIsNotSignedAgain(t *testing.T) {
	for _, chains := range [][2]lockpair.Chain{soqForLitecoin, {lockpair.Litecoin, lockpair.Soqucoin}} {
		t.Run(fmt.Sprintf("%s for %s", chains[0], chains[1]), func(t *testing.T) {
			b := newResponder(t, chains[0], chains[1])
			b.accept()
			b.lockI(b.terms.Initiator.Amount, b.i.depth)
			b.r.pool = append(b.r.pool, pending{LockR, Found{TxID: txLockR, Index: 1, Value: b.terms.Responder.Amount, Raw: rawPublic}})
			if err := b.stepErr(); !errors.Is(err, ErrFundingWaits) || b.fundings() != 0 {
				t.Fatalf("with the first funding at the node: %v; %d fundings", err, b.fundings())
			}
			seeing := b.m.R.Leg
			b.m.R.Leg = late{seeing, b.r}
			if err := b.stepErr(); !errors.Is(err, errTipMoved) || !errors.Is(err, ErrUnsent) || b.fundings() != 0 {
				t.Fatalf("with the first funding mined after the search: %v; %d fundings", err, b.fundings())
			}
			b.m.R.Leg = seeing
			b.want(StateAttention) // a lock of the script, and no funding in the record
			if b.fundings() != 0 || len(b.r.outs[LockR]) != 1 || len(b.r.pool) != 0 {
				t.Fatalf("%d fundings; %d outputs of lock R in blocks", b.fundings(), len(b.r.outs[LockR]))
			}
		})
	}
}
